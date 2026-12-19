import hashlib
import ipaddress
import json
import socket
from concurrent.futures import ThreadPoolExecutor

import httpx
from curl_cffi import requests as curl_requests

from app.config import DEFAULTS
from app.ig import IG_ORIGIN
from app.ippure import CF_SUMMARY_URL, CHROME_HEADERS
from app.merge import dedup_key
from app.names import country_from_name, is_racknerd
from app.purity_history import _replace_history
from app.schedule import now_cst


SITES = ('https://api.ipify.org', 'https://checkip.amazonaws.com', 'https://ipv4.icanhazip.com')
CN_SITES = ('https://ip.3322.net', 'https://ipv4.ddnspod.com')
BACKUP_SITES = ('https://v4.ident.me', 'https://ipv4.ip.sb/ip')
IPV6_SITES = ('https://api6.ipify.org', 'https://ipv6.icanhazip.com', 'https://ipv6.ip.sb/ip')
TRACE_SITES = {'trace': 'https://www.cloudflare.com/cdn-cgi/trace', 'ipsb': 'https://api.ip.sb/geoip'}
KNOWN_SITES = frozenset((*SITES, *CN_SITES, *BACKUP_SITES, *IPV6_SITES, *TRACE_SITES.values(),
                         DEFAULTS['purity_info_url'], CF_SUMMARY_URL, IG_ORIGIN + '/cdn-cgi/trace'))
DYNAMIC = '本轮出口变化'
CHANGED = '历史出口变化'
UNKNOWN = '出口验证不足'
DUPLICATE = '同出口同协议重复'


def public_ip(value):
    if not isinstance(value, str) or '%' in value:
        return None
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if address.version == 6 and (address.ipv4_mapped or address.is_site_local or address.is_reserved):
        return None
    return str(address) if address.is_global and not address.is_multicast else None


def public_ipv4(value):
    address = public_ip(value)
    return address if address and ':' not in address else None


def local_ipv6():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as route:
            route.connect(('2606:4700:4700::1111', 443))
            return public_ip(route.getsockname()[0])
    except OSError:
        return None


def local_ipv4():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
            route.connect(('1.1.1.1', 443))
            return public_ipv4(route.getsockname()[0])
    except OSError:
        return None


def allows_rotation(policy, addresses):
    if policy != 'subnet':
        return policy == 'any'
    if len(addresses) < 2 or not all(public_ip(ip) for ip in addresses):
        return False
    return all(len({ipaddress.ip_network((ip, prefix), strict=False) for ip in addresses
                    if (':' in ip) == ipv6}) <= 1 for ipv6, prefix in ((False, 24), (True, 64)))


def repeated_sources(samples, exclude=None):
    return len(samples) == 2 and sum(bool(first and second and exclude not in (first, second))
                                     for first, second in zip(*samples)) >= 2


def add_site(sites, address, url):
    address = public_ip(address)
    if address and url in KNOWN_SITES:
        urls = sites.setdefault(address, [])
        if url not in urls:
            urls.append(url)


def sample_exit(checker, proxy):
    stats = checker.exit_site_stats = {}
    sources = checker.exit_ip_sites = {}
    local = local_ipv4()

    def query(url):
        try:
            ipv6 = url in IPV6_SITES
            with checker._score_session(5, CHROME_HEADERS, not ipv6) as client:
                response = client.get(url)
                if response.status_code != 200:
                    return None, f'HTTP {response.status_code}'
                address = public_ip(response.text)
                if not address or (':' in address) != ipv6:
                    return None, '无效地址'
                return address, '本机地址' if address == local else '有效'
        except (curl_requests.exceptions.RequestException, httpx.HTTPError, OSError, ValueError) as error:
            if isinstance(error, (TimeoutError, httpx.TimeoutException)):
                return None, '超时'
            return None, {6: '解析失败', 28: '超时', 35: 'TLS 握手失败', 60: '证书错误'}.get(
                getattr(error, 'code', None), '请求失败')

    def collect(sites):
        values = []
        for url, (address, status) in zip(sites, pool.map(query, sites)):
            counts = stats.setdefault(url, {})
            counts[status] = counts.get(status, 0) + 1
            add_site(sources, address, url)
            values.append(address)
        return values

    try:
        checker._select(proxy['name'])
    except (httpx.HTTPError, OSError, ValueError):
        return []
    with ThreadPoolExecutor(max_workers=len(SITES)) as pool:
        first = collect(SITES)
        policy = getattr(checker, 'exit_policy', 'subnet')
        addresses = set(first) - {None, local}
        if len(addresses) > 1 and not allows_rotation(policy, addresses):
            return [first]
        second = collect(SITES) if any(first) else [None] * len(SITES)
        samples = [first, second]
        addresses.update(set(second) - {None, local})
        if repeated_sources(samples, local) or (len(addresses) > 1 and not allows_rotation(policy, addresses)):
            return samples
        if country_from_name(proxy['name']) in ('CN', None):
            mainland = collect(CN_SITES)
            first.extend(mainland)
            second.extend(collect(CN_SITES) if any(mainland) else [None] * len(CN_SITES))
            addresses.update(set(first + second) - {None, local})
            if repeated_sources(samples, local) or (len(addresses) > 1 and not allows_rotation(policy, addresses)):
                return samples
        backup = collect(BACKUP_SITES + IPV6_SITES)
        first.extend(backup[:len(BACKUP_SITES)])
        if any(backup[:len(BACKUP_SITES)]):
            second.extend(collect(BACKUP_SITES))
        addresses.update(set(first + second) - {None, local})
        if repeated_sources(samples, local) or (len(addresses) > 1 and not allows_rotation(policy, addresses)):
            return samples
        if local and is_racknerd(proxy) and not addresses and repeated_sources(samples):
            return samples
        first6 = backup[len(BACKUP_SITES):]
        if any(first6):
            samples6 = [first6, collect(IPV6_SITES)]
            if repeated_sources(samples6) or not any(first + second):
                return samples6
        return samples


class ExitHistory:
    def __init__(self, cfg):
        self.local_ip = local_ipv4()
        self.local_v6 = local_ipv6()
        self.policy = getattr(cfg, 'data', {}).get('exit_policy', 'subnet')
        self.verification = getattr(cfg, 'data', {}).get('exit_verification', 'strict')
        self.path = cfg.path.parent / 'fixed_exits.json'
        self.entries = json.loads(self.path.read_text(encoding='utf-8')) if self.path.exists() else {}
        if not isinstance(self.entries, dict):
            raise ValueError('固定出口历史格式无效')

    @staticmethod
    def identity(proxy):
        config = {field: value for field, value in proxy.items() if field not in ('sub_tag', 'x-toolall-mihomo')}
        return hashlib.sha256(dedup_key(config).encode()).hexdigest()

    def known_dynamic(self, proxy):
        entry = self.entries.get(self.identity(proxy))
        return self.dynamic(entry) and not allows_rotation(self.policy, self.history_ips(entry))

    @staticmethod
    def history_ips(entry):
        if isinstance(entry, dict):
            return set(entry.get('ips', []))
        return {entry} if public_ip(entry) else set()

    @staticmethod
    def dynamic(entry):
        return entry == 'changed' or isinstance(entry, dict) and entry.get('status') == 'changed'

    def save(self):
        _replace_history(self.path, json.dumps(self.entries, ensure_ascii=False).encode())

    def page(self, query, page, size):
        rows = []
        query = query.strip().casefold()
        for identity, entry in self.entries.items():
            if not self.dynamic(entry):
                continue
            detail = entry if isinstance(entry, dict) else {}
            row = {field: detail.get(field, '') for field in ('name', 'protocol', 'server', 'seen', 'marked')}
            row.update(id=identity, ips=detail.get('ips', []), ip_sites=detail.get('ip_sites', {}))
            if not query or query in ' '.join((row['name'], row['protocol'], row['server'], identity, *row['ips'])).casefold():
                rows.append(row)
        rows.sort(key=lambda row: (row['marked'], row['seen'], row['id']), reverse=True)
        page = min(page, max(1, (len(rows) + size - 1) // size))
        return {'items': rows[(page - 1) * size:page * size], 'total': len(rows), 'page': page}

    def clear_dynamic(self, identity=None):
        keys = [key for key, value in self.entries.items()
                if (identity is None or key == identity) and self.dynamic(value)]
        for key in keys:
            del self.entries[key]
        if keys:
            self.save()
        return len(keys)

    def evaluate(self, proxy, record):
        samples = [[public_ip(ip) for ip in row] for row in record.get('exit_samples', [])]
        addresses = {address for row in samples for address in row if address}
        relaxed = self.verification in ('relaxed', 'optional')
        if relaxed:
            for value, urls in record.get('exit_ip_sites', {}).items():
                if (address := public_ip(value)) and KNOWN_SITES.intersection(urls):
                    addresses.add(address)
            if address := public_ip(record.get('trace_ip')):
                addresses.add(address)
            for metric in ('cf', 'ig'):
                if record.get(metric + '_measured') and (address := public_ip(record.get(metric + '_exit_ip'))):
                    addresses.add(address)
            if not addresses:
                return UNKNOWN, []
            if not is_racknerd(proxy) or record.get('front_key'):
                addresses.difference_update((self.local_ip, self.local_v6))
                if not addresses:
                    return UNKNOWN, []
            ipv4 = {ip for ip in addresses if ':' not in ip}
            addresses = ipv4 or addresses
        is_v6 = any(':' in ip for ip in addresses)
        if is_v6 and (self.local_v6 in addresses or any(':' not in ip for ip in addresses)):
            return UNKNOWN, sorted(addresses)
        probes = {address for field in ('trace_ip', 'exit_ip', 'cf_exit_ip', 'ig_exit_ip')
                  if (address := public_ip(record.get(field))) and (':' in address) == is_v6}
        if relaxed:
            probes.intersection_update(addresses)
        else:
            addresses.update(probes)
        previous = self.entries.get(self.identity(proxy))
        local = self.local_ip
        if local in addresses and (len(addresses) > 1 or record.get('front_key')):
            addresses.remove(local)
            if not addresses or local in probes:
                return UNKNOWN, sorted(addresses)
        observed = sorted(addresses)
        if (len(addresses) > 1 or record.get('cf_ip_mismatch') or record.get('ig_ip_mismatch')
                or record.get('purity_ip_mismatch')) and not allows_rotation(self.policy, addresses):
            return DYNAMIC, observed
        known = self.history_ips(previous)
        history = {ip for ip in known if (':' in ip) == is_v6}
        if self.dynamic(previous) and not allows_rotation(self.policy, known):
            return CHANGED, observed
        if history and addresses - history and (local in history or local in addresses):
            return UNKNOWN, observed
        if not relaxed and (len(samples) != 2 or sum(
                first in addresses and second in addresses for first, second in zip(*samples)) < 2):
            return UNKNOWN, observed
        if history and addresses - history and not allows_rotation(self.policy, history | addresses):
            return CHANGED, sorted(history | addresses)
        return None, observed

    def verify(self, proxies, records):
        stamp = now_cst().strftime('%Y-%m-%d %H:%M:%S')
        for proxy in proxies:
            key = dedup_key(proxy)
            record = records.get(key, {})
            identity = self.identity(proxy)
            previous = self.entries.get(identity)
            sources = previous.get('ip_sites', {}) if isinstance(previous, dict) else {}
            if self.dynamic(previous):
                previous = 'changed'
            if previous == 'changed' and record:
                self.remember(identity, proxy, [], stamp, legacy=True)
            if not record.get('connected') and not record.get('exit_only'):
                continue
            reason, observed = self.evaluate(proxy, record)
            current = record.pop('exit_ip_sites', {})
            if record.get('cf_measured'):
                add_site(current, record.get('cf_exit_ip'), CF_SUMMARY_URL)
            if record.get('ig_measured'):
                add_site(current, record.get('ig_exit_ip'), IG_ORIGIN + '/cdn-cgi/trace')
            samples = record.pop('exit_samples', [])
            record['observed_ips'] = observed
            if record.get('exit_only'):
                record['connected'] = reason is None
            if (reason == UNKNOWN and self.verification == 'optional' and not observed
                    and record.get('connected') and not record.get('connectivity_skipped')
                    and not record.get('exit_only') and not any(ip for row in samples for ip in row)
                    and not current and not record.get('trace_ip')):
                record['exit_unverified'] = True
                record.pop('exit_ip', None)
                continue
            if reason:
                record['exit_rejection'] = reason
            else:
                if CN_SITES[0] in record.get('exit_site_stats', {}) and repeated_sources(
                        [row[:len(SITES) + len(CN_SITES)] for row in samples], self.local_ip) and ':' not in observed[0]:
                    record['cn_exit_recovered'] = True
                if record.get('exit_ip') not in observed:
                    record['exit_ip'] = observed[0]
                combined = self.history_ips(self.entries.get(identity)) | set(observed)
                if previous == 'changed' or len(combined) > len({':' in ip for ip in combined}):
                    record['dynamic_exit_passed'] = True
                    record['exit_rotation'] = ('subnet' if allows_rotation('subnet', combined)
                                               else 'cross' if len(combined) > 1 else 'unknown')
                    self.remember(identity, proxy, combined, stamp, legacy=previous == 'changed')
                else:
                    self.entries[identity] = observed[0] if len(combined) == 1 else {'status': 'fixed', 'ips': sorted(combined)}
                    record['fixed_exit'] = True
            if reason in (CHANGED, DYNAMIC):
                self.remember(identity, proxy, record['observed_ips'], stamp, legacy=previous == 'changed')
            entry = self.entries.get(identity)
            for address in self.history_ips(entry).intersection(observed):
                for url in current.get(address, []):
                    add_site(sources, address, url)
            if sources:
                if isinstance(entry, str) and public_ip(entry):
                    entry = self.entries[identity] = {'status': 'fixed', 'ips': [entry]}
                if isinstance(entry, dict):
                    entry['ip_sites'] = sources
        self.save()

    def remember(self, identity, proxy, addresses, stamp, legacy):
        old = self.entries.get(identity)
        detail = old if isinstance(old, dict) else {}
        self.entries[identity] = {
            'status': 'changed', 'name': str(proxy.get('name', ''))[:256],
            'server': str(proxy.get('server', ''))[:256], 'protocol': str(proxy.get('type', '')),
            'marked': detail.get('marked', '' if legacy else stamp), 'seen': stamp,
            'ips': sorted(self.history_ips(old) | set(addresses)),
            'ip_sites': detail.get('ip_sites', {}),
        }


def quality(record):
    if record.get('exit_only'):
        return -record.get('exit_successes', 0), record.get('exit_elapsed_ms', float('inf'))
    attempts = record.get('connectivity_attempts') or 0
    rate = record.get('connectivity_successes', 0) / attempts if attempts else -1
    return -rate, record.get('delay_ms') or float('inf')


def best_per_exit(proxies, records, rejected):
    def group(proxy):
        key = dedup_key(proxy)
        return records[key].get('exit_ip') or key, proxy['type'].lower()

    winners = {}
    for proxy in proxies:
        current = winners.get(group(proxy))
        if current is None or quality(records[dedup_key(proxy)]) < quality(records[dedup_key(current)]):
            winners[group(proxy)] = proxy
    kept = []
    for proxy in proxies:
        winner = winners[group(proxy)]
        if proxy is winner:
            kept.append(proxy)
        else:
            address, protocol = group(proxy)
            rejected.append(f"{proxy['name']} · {protocol} {address} → 保留 {winner['name']}")
    return kept


def removed(before, after):
    retained = {dedup_key(proxy) for proxy in after}
    return [proxy['name'] for proxy in before if dedup_key(proxy) not in retained]
