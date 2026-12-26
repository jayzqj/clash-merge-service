import hashlib
import ipaddress
import json
import math
import os
import socket
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

import httpx
from curl_cffi import requests as curl_requests

from app.config import DEFAULTS
from app.ippure import CHROME_HEADERS
from app.ippure_parser import parse_asn, parse_org
from app.merge import config_id, dedup_key
from app.names import country_from_name, is_racknerd, valid_country_code
from app.purity_history import _replace_history
from app.schedule import CST, now_cst


SITES = ('https://api.ipify.org', 'https://checkip.amazonaws.com', 'https://ipv4.icanhazip.com')
CN_SITES = ('https://ip.3322.net', 'https://ipv4.ddnspod.com')
BACKUP_SITES = ('https://v4.ident.me', 'https://ipv4.ip.sb/ip')
IPV6_SITES = ('https://api6.ipify.org', 'https://ipv6.icanhazip.com', 'https://ipv6.ip.sb/ip')
IPQUERY = 'https://api.ipquery.io/?format=json'
IPINFO = 'https://api.ipinfo.io/lite/me'
IPINFO_LOOKUP = 'https://api.ipinfo.io/lite/{ip}'
TRACE_SITES = {'trace': 'https://www.cloudflare.com/cdn-cgi/trace', 'ipsb': 'https://api.ip.sb/geoip'}
KNOWN_SITES = frozenset((IPQUERY, IPINFO, *SITES, *CN_SITES, *BACKUP_SITES, *IPV6_SITES, *TRACE_SITES.values(),
                         DEFAULTS['purity_info_url']))
DYNAMIC = '本轮出口变化'
CHANGED = '历史出口变化'
UNKNOWN = '出口验证不足'
DUPLICATE = '同出口同协议重复'
_CF_WARP_NETWORKS = tuple(ipaddress.ip_network(cidr) for cidr in (
    '104.16.0.0/12',
    '172.64.0.0/13',
    '162.158.0.0/15',
    '198.41.128.0/17',
    '2606:4700::/32',
))
_CF_FRONTED_SITES = frozenset((TRACE_SITES['trace'], DEFAULTS['purity_info_url']))
_MULTI_LABEL_TLDS = frozenset((
    'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn', 'ac.cn',
    'co.uk', 'org.uk', 'ac.uk', 'co.jp', 'ne.jp', 'or.jp',
    'com.hk', 'com.tw', 'com.sg', 'com.au', 'co.kr', 'com.br', 'co.nz', 'co.in',
))


def is_cf_warp_ip(ip: str | None) -> bool:
    clean = public_ip(ip)
    if not clean:
        return False
    addr = ipaddress.ip_address(clean)
    return any(addr in net for net in _CF_WARP_NETWORKS if addr.version == net.version)


def entry_route_group(proxy: dict) -> str:
    raw = proxy.get('server') if isinstance(proxy, dict) else None
    if not isinstance(raw, str):
        return 'unknown'
    host = raw.strip().lower()
    if not host:
        return 'unknown'
    if host.startswith('['):
        end = host.find(']')
        host = host[1:end] if end != -1 else host[1:]
    elif host.count(':') == 1:
        host = host.split(':', 1)[0]
    host = host.rstrip('.')
    if not host:
        return 'unknown'
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        addr = None
    if addr is not None:
        if addr.version == 4:
            return f'v4:{ipaddress.ip_network((addr, 24), strict=False)}'
        if addr.ipv4_mapped:
            return f'v4:{ipaddress.ip_network((addr.ipv4_mapped, 24), strict=False)}'
        return f'v6:{ipaddress.ip_network((addr, 48), strict=False)}'
    labels = [part for part in host.split('.') if part]
    if not labels:
        return 'unknown'
    if len(labels) <= 2:
        return f'dom:{".".join(labels)}'
    if '.'.join(labels[-2:]) in _MULTI_LABEL_TLDS:
        return f'dom:{".".join(labels[-3:])}'
    return f'dom:{".".join(labels[-2:])}'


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


def requires_external_exit(verification, proxy, record):
    return (verification in ('optional', 'relaxed')
            and (not is_racknerd(proxy) or bool(record.get('front_key'))))


def _ipquery_result(data):
    if not isinstance(data, dict) or not (address := public_ip(data.get('ip'))):
        return None
    location = data.get('location')
    isp = data.get('isp')
    if not isinstance(isp, dict):
        isp = {}
    result = {
        'ip': address,
        'country': valid_country_code(location.get('country_code')) if isinstance(location, dict) else None,
        'asn': parse_asn(isp.get('asn')),
        'organization': parse_org(isp.get('org')) or parse_org(isp.get('isp')),
    }
    risk = data.get('risk')
    if isinstance(risk, dict):
        raw_score = risk.get('risk_score')
        if (not isinstance(raw_score, bool)
                and isinstance(raw_score, (int, float))
                and math.isfinite(raw_score)
                and 0 <= raw_score <= 100):
            result['risk_score'] = int(raw_score)
        else:
            result['risk_score'] = None
        for flag in ('is_datacenter', 'is_proxy', 'is_vpn', 'is_tor', 'is_mobile'):
            value = risk.get(flag)
            result[flag] = value if type(value) is bool else None
    return result


def ipinfo_token():
    token = os.environ.get('IPINFO_TOKEN', '').strip()
    return token if token.isascii() and token.isprintable() and ' ' not in token else ''


def _ipinfo_result(data):
    if not isinstance(data, dict) or not (address := public_ip(data.get('ip'))):
        return None
    return {
        'ip': address,
        'country': valid_country_code(data.get('country_code')),
        'asn': parse_asn(data.get('asn')),
        'organization': parse_org(data.get('as_name')),
    }


def sampled_country(record, address):
    if not address:
        return None, None
    for provider in ('ipquery', 'ipinfo'):
        result = record.get(provider) or {}
        if public_ip(result.get('ip')) == address and (country := valid_country_code(result.get('country'))):
            return provider, country
    return None, None


def repeated_sources(samples, exclude=None):
    return len(samples) == 2 and sum(bool(first and second and exclude not in (first, second))
                                     for first, second in zip(*samples)) >= 2


def add_site(sites, address, url):
    address = public_ip(address)
    if address and url in KNOWN_SITES:
        urls = sites.setdefault(address, [])
        if url not in urls:
            urls.append(url)


def _obs_status(label: str) -> tuple[str, str | None]:
    if label == '有效':
        return 'ok', None
    if label == '本机地址':
        return 'local_ip', label
    if label == '无效地址':
        return 'invalid', label
    if label == '超时':
        return 'timeout', label
    return 'http_err', label


def _build_exit_observations(samples, current_sites, existing_obs, local_ip, local_v6):
    obs = []
    seen_round0 = set()
    if isinstance(existing_obs, list) and existing_obs:
        for item in existing_obs:
            if not isinstance(item, dict) or not item.get('site_url'):
                continue
            obs.append({
                'site_url': str(item['site_url'])[:256],
                'round_no': int(item.get('round_no', 0) or 0),
                'observed_ip': item.get('observed_ip'),
                'status': str(item.get('status') or 'ok'),
                'error_detail': item.get('error_detail'),
            })
    elif isinstance(samples, list):
        for round_idx, row in enumerate(samples, start=1):
            if not isinstance(row, list):
                continue
            if len(row) == len(IPV6_SITES) and any(isinstance(ip, str) and ':' in ip for ip in row):
                urls = IPV6_SITES
            else:
                urls = (*SITES, *CN_SITES, *BACKUP_SITES)
            for idx, ip in enumerate(row):
                url = urls[idx] if idx < len(urls) else f'sample-{idx}'
                clean = public_ip(ip)
                if clean:
                    status = 'local_ip' if clean in (local_ip, local_v6) else 'ok'
                    err = '本机地址' if status == 'local_ip' else None
                else:
                    continue
                obs.append({
                    'site_url': url,
                    'round_no': round_idx,
                    'observed_ip': clean,
                    'status': status,
                    'error_detail': err,
                })
                seen_round0.add((url, clean))
    if isinstance(current_sites, dict):
        for addr, urls in current_sites.items():
            clean = public_ip(addr)
            if not clean or not isinstance(urls, list):
                continue
            for url in urls:
                if (url, clean) in seen_round0:
                    continue
                # Skip duplicate round-0 entry if already recorded from sample_exit rounds
                if any(o['site_url'] == url and o['observed_ip'] == clean for o in obs):
                    continue
                status = 'local_ip' if clean in (local_ip, local_v6) else 'ok'
                obs.append({
                    'site_url': str(url)[:256],
                    'round_no': 0,
                    'observed_ip': clean,
                    'status': status,
                    'error_detail': '本机地址' if status == 'local_ip' else None,
                })
    return obs


def _confirmed_local_front(proxy, samples, local):
    # Two independent sites must agree in both rounds before skipping fallbacks.
    return (bool(local) and is_racknerd(proxy) and repeated_sources(samples)
            and all(ip == local for row in samples for ip in row if ip))


def sample_exit(checker, proxy):
    stats = checker.exit_site_stats = {}
    sources = checker.exit_ip_sites = {}
    observations = checker.exit_round_observations = []
    round_counts: dict[str, int] = {}
    local = local_ipv4()
    local_v6 = local_ipv6()
    checker.ipquery_result = None
    checker.ipinfo_result = None
    token = ipinfo_token()

    def query(url):
        try:
            use_ipinfo = url in (IPINFO, IPINFO_LOOKUP)
            headers = CHROME_HEADERS
            target = url
            if use_ipinfo:
                headers = {**CHROME_HEADERS, 'Authorization': f'Bearer {token}'}
                if url == IPINFO_LOOKUP:
                    target = url.format(ip=checker.ipquery_result['ip'])
            force_ipv4 = url not in IPV6_SITES and not use_ipinfo
            with checker._score_session(5, headers, force_ipv4) as client:
                response = client.get(target)
                if response.status_code != 200:
                    return None, f'HTTP {response.status_code}'
                if url != IPQUERY and not use_ipinfo:
                    address = public_ip(response.text)
                    if not address or (':' in address) != (url in IPV6_SITES):
                        return None, '无效地址'
                    return address, '本机地址' if address in (local, local_v6) else '有效'
                result = _ipinfo_result(response.json()) if use_ipinfo else _ipquery_result(response.json())
                if not result:
                    return None, '无效地址'
                address = result['ip']
                if address in (local, local_v6):
                    return address, '本机地址'
                if url == IPINFO_LOOKUP and address != checker.ipquery_result['ip']:
                    return None, '出口地址不一致'
                if use_ipinfo:
                    checker.ipinfo_result = result
                else:
                    checker.ipquery_result = result
                return address, '有效'
        except ValueError:
            return None, '无效地址'
        except (curl_requests.exceptions.RequestException, httpx.HTTPError, OSError) as error:
            if isinstance(error, (TimeoutError, httpx.TimeoutException)):
                return None, '超时'
            return None, {6: '解析失败', 28: '超时', 35: 'TLS 握手失败', 60: '证书错误'}.get(
                getattr(error, 'code', None), '请求失败')

    def collect(sites):
        values = []
        for url, (address, status) in zip(sites, pool.map(query, sites)):
            counts = stats.setdefault(url, {})
            counts[status] = counts.get(status, 0) + 1
            # A lookup of a supplied address provides metadata, never an independent exit observation.
            if url == IPINFO_LOOKUP:
                continue
            round_no = round_counts.get(url, 0) + 1
            round_counts[url] = round_no
            obs_status, obs_err = _obs_status(status)
            observations.append({
                'site_url': url,
                'round_no': round_no,
                'observed_ip': address,
                'status': obs_status,
                'error_detail': obs_err,
            })
            add_site(sources, address, url)
            values.append(address)
        return values

    try:
        checker._select(proxy['name'])
    except (httpx.HTTPError, OSError, ValueError):
        return []
    with ThreadPoolExecutor(max_workers=len(SITES)) as pool:
        policy = getattr(checker, 'exit_policy', 'subnet')
        if getattr(checker, 'exit_verification', 'strict') in ('relaxed', 'optional') and not is_racknerd(proxy):
            primary = collect([IPQUERY])
            if token and not (checker.ipquery_result and checker.ipquery_result['country']):
                if checker.ipquery_result:
                    collect([IPINFO_LOOKUP])
                else:
                    primary.extend(collect([IPINFO]))
            if policy == 'any':
                if checker.ipquery_result or checker.ipinfo_result:
                    return [primary]
                fallback = collect(SITES[:2])
                if any(ip and ip != local for ip in fallback):
                    return [primary + fallback]
                retry = collect((*SITES[:2], IPV6_SITES[0]))
                return [primary + fallback, [None] * len(primary) + retry]
        first = collect(SITES)
        addresses = set(first) - {None, local}
        if len(addresses) > 1 and not allows_rotation(policy, addresses):
            return [first]
        second = collect(SITES) if any(first) else [None] * len(SITES)
        samples = [first, second]
        addresses.update(set(second) - {None, local})
        if _confirmed_local_front(proxy, samples, local):
            return samples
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
        data = getattr(cfg, 'data', {})
        self.policy = data.get('exit_policy', 'subnet')
        self.verification = data.get('exit_verification', 'strict')
        raw_ttl = data.get('dynamic_exit_ttl_days', 7)
        if (isinstance(raw_ttl, bool)
                or not isinstance(raw_ttl, (int, float))
                or not math.isfinite(raw_ttl)
                or raw_ttl < 0):
            raw_ttl = 7
        self.ttl_days = raw_ttl
        self.default_purity = data.get('purity_info_url', DEFAULTS['purity_info_url']) == DEFAULTS['purity_info_url']
        self.path = cfg.path.parent / 'fixed_exits.json'
        self.entries = json.loads(self.path.read_text(encoding='utf-8')) if self.path.exists() else {}
        if not isinstance(self.entries, dict):
            raise ValueError('固定出口历史格式无效')

    @staticmethod
    def identity(proxy):
        config = {field: value for field, value in proxy.items() if field not in ('sub_tag', 'x-toolall-mihomo')}
        return hashlib.sha256(dedup_key(config).encode()).hexdigest()

    def _is_expired(self, entry) -> bool:
        if self.ttl_days <= 0 or not isinstance(entry, dict) or not self.dynamic(entry):
            return False
        marked = entry.get('marked')
        if not isinstance(marked, str) or not marked.strip():
            return False
        try:
            marked_at = datetime.strptime(marked.strip(), '%Y-%m-%d %H:%M:%S').replace(tzinfo=CST)
        except ValueError:
            return False
        return (now_cst() - marked_at) >= timedelta(days=self.ttl_days)

    def _previous(self, proxy, record):
        entry = self.entries.get(self.identity(proxy))
        if self._is_expired(entry):
            return None
        if not entry or not requires_external_exit(self.verification, proxy, record):
            return entry
        local = {self.local_ip, self.local_v6}
        if not isinstance(entry, dict):
            return None if entry in local else entry
        # Older versions could persist the server's IP as a second exit after an IPPure mismatch.
        known = self.history_ips(entry)
        sites = entry.get('ip_sites', {})
        if local.isdisjoint(known) and local.isdisjoint(sites):
            return entry
        external = known - local
        if not external and known:
            return None
        clean = dict(entry, ips=sorted(external),
                     ip_sites={ip: urls for ip, urls in sites.items() if ip not in local})
        if external != known and len(external) == 1:
            clean['status'] = 'fixed'
        return clean

    def known_dynamic(self, proxy):
        entry = self._previous(proxy, {})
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
            if not self.dynamic(entry) or self._is_expired(entry):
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

    def warp_general_ip(self, record, address, *, mismatch=False):
        if not is_cf_warp_ip(address) or address in (self.local_ip, self.local_v6):
            return None
        # CDN ownership alone does not establish a separate IPv4 egress.
        if ':' not in address and not address.startswith('104.28.'):
            return None
        sites = set(record.get('exit_ip_sites', {}).get(address, ()))
        if mismatch:
            if not self.default_purity or DEFAULTS['purity_info_url'] not in sites:
                return None
        else:
            # ip.sb may have supplied the final lookup after Trace returned a different IP.
            provider = record.get('exit_lookup') if record.get('trace_ip') == address else None
            if provider in TRACE_SITES:
                sites.add(TRACE_SITES[provider])
            if provider in ('ipquery', 'ipinfo') or TRACE_SITES['trace'] not in sites:
                return None
        if not sites <= _CF_FRONTED_SITES:
            return None
        samples = [[public_ip(ip) for ip in row] for row in record.get('exit_samples', [])]
        candidates = {ip for row in samples for ip in row if ip} - {self.local_ip, self.local_v6}
        if len(candidates) != 1:
            return None
        candidate = next(iter(candidates))
        if is_cf_warp_ip(candidate) or (':' in candidate) != (':' in address):
            return None
        if len(samples) != 2 or sum(a == b == candidate for a, b in zip(*samples)) < 2:
            return None
        return candidate

    def evaluate(self, proxy, record):
        samples = [[public_ip(ip) for ip in row] for row in record.get('exit_samples', [])]
        addresses = {address for row in samples for address in row if address}
        relaxed = self.verification in ('relaxed', 'optional')
        external_only = requires_external_exit(self.verification, proxy, record)
        record.pop('cf_warp_split_ip', None)
        trace_ip = public_ip(record.get('trace_ip'))
        warp_trace_ip = trace_ip if self.warp_general_ip(record, trace_ip) else None
        if relaxed and trace_ip and record.get('exit_lookup') == 'ipsb':
            trace_sites = [ip for ip, urls in record.get('exit_ip_sites', {}).items()
                           if TRACE_SITES['trace'] in urls]
            if len(trace_sites) == 1 and self.warp_general_ip(record, trace_sites[0]) == trace_ip:
                warp_trace_ip = trace_sites[0]
        mismatch_ip = public_ip(record.get('purity_mismatch_ip'))
        warp_mismatch = bool(self.warp_general_ip(record, mismatch_ip, mismatch=True))
        split_ips = {ip for ip in (warp_trace_ip, mismatch_ip if warp_mismatch else None) if ip}
        if warp_trace_ip:
            record['cf_warp_split_ip'] = warp_trace_ip
        if relaxed:
            for value, urls in record.get('exit_ip_sites', {}).items():
                if (address := public_ip(value)) and KNOWN_SITES.intersection(urls):
                    if address in split_ips:
                        continue
                    addresses.add(address)
            if trace_ip and trace_ip != warp_trace_ip:
                addresses.add(trace_ip)
            if record.get('measured') and (address := public_ip(record.get('exit_ip'))):
                if address not in split_ips:
                    addresses.add(address)
            if not addresses:
                return UNKNOWN, []
            if external_only:
                addresses.difference_update((self.local_ip, self.local_v6))
                if not addresses:
                    return UNKNOWN, []
            ipv4 = {ip for ip in addresses if ':' not in ip}
            addresses = ipv4 or addresses
        is_v6 = any(':' in ip for ip in addresses)
        if is_v6 and (self.local_v6 in addresses or any(':' not in ip for ip in addresses)):
            return UNKNOWN, sorted(addresses)
        probes = {address for field in ('trace_ip', 'exit_ip')
                  if (address := public_ip(record.get(field)))
                  and (':' in address) == is_v6
                  and address not in split_ips}
        if relaxed:
            probes.intersection_update(addresses)
        else:
            addresses.update(probes)
        previous = self._previous(proxy, record)
        local = self.local_ip
        if local in addresses and (len(addresses) > 1 or record.get('front_key')):
            addresses.remove(local)
            if not addresses or local in probes:
                return UNKNOWN, sorted(addresses)
        observed = sorted(addresses)
        if warp_mismatch:
            record['cf_warp_split_ip'] = mismatch_ip
            mismatch_ip = None
        local_mismatch = bool(mismatch_ip and external_only and mismatch_ip in (self.local_ip, self.local_v6))
        if local_mismatch or (mismatch_ip and relaxed and self.policy == 'any' and (':' in mismatch_ip) != is_v6):
            mismatch_ip = None
        if mismatch_ip:
            if (':' in mismatch_ip) != is_v6:
                return DYNAMIC, sorted(addresses | {mismatch_ip})
            check_addrs = addresses | {mismatch_ip}
            if not allows_rotation(self.policy, check_addrs):
                return DYNAMIC, sorted(check_addrs)
            addresses = check_addrs
            observed = sorted(addresses)
        elif (len(addresses) > 1 or (record.get('purity_ip_mismatch') and not local_mismatch and not warp_mismatch)) and not allows_rotation(self.policy, addresses):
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

    def _bind_country(self, record, probed_ip, mismatch, *, local_front=False):
        address = record.get('exit_ip')
        lookup = record.get('exit_lookup')
        country = valid_country_code(record.get('country'))
        source = record.get('country_source') or lookup
        provider, sampled = sampled_country(record, address)
        trace_ip = public_ip(record.get('trace_ip'))
        if not address or (address in (self.local_ip, self.local_v6) and not local_front):
            country = None
        elif sampled:
            country = sampled
            record.update(exit_lookup=provider, exit_ip_only=False)
            record.pop('country_source', None)
            record.pop('exit_error', None)
        elif source == 'mmdb':
            if probed_ip != address:
                country = None
        elif source in TRACE_SITES and not record.get('measured'):
            if trace_ip != address:
                country = None
        elif probed_ip != address or mismatch or source in ('ipquery', 'ipinfo'):
            country = None

        if country:
            record['country'] = country
        else:
            record.pop('country', None)
            record.pop('country_source', None)
            record.pop('country_rejected', None)
            if lookup in (*TRACE_SITES, 'ipquery', 'ipinfo', 'mmdb'):
                record.pop('exit_lookup', None)

    def verify(self, proxies, records):
        stamp = now_cst().strftime('%Y-%m-%d %H:%M:%S')
        for proxy in proxies:
            key = dedup_key(proxy)
            record = records.get(key, {})
            identity = self.identity(proxy)
            previous = self._previous(proxy, record)
            if previous is None:
                self.entries.pop(identity, None)
            else:
                self.entries[identity] = previous
            sources = previous.get('ip_sites', {}) if isinstance(previous, dict) else {}
            if self.dynamic(previous):
                previous = 'changed'
            if previous == 'changed' and record:
                self.remember(identity, proxy, [], stamp, legacy=True)
            if not record.get('connected') and not record.get('exit_only'):
                continue
            reason, observed = self.evaluate(proxy, record)
            current = record.pop('exit_ip_sites', {})
            samples = record.pop('exit_samples', [])
            round_obs = record.pop('exit_round_observations', None)
            snapshot_obs = _build_exit_observations(samples, current, round_obs, self.local_ip, self.local_v6)
            if snapshot_obs:
                record['exit_observations'] = snapshot_obs
            record['observed_ips'] = observed
            if record.get('exit_only'):
                record['connected'] = reason is None
            if (reason == UNKNOWN and not observed and requires_external_exit(self.verification, proxy, record)
                    and any(o.get('status') == 'local_ip' for o in snapshot_obs)):
                record['exit_error'] = '多站复核仅返回服务器本机 IP'
                record['exit_local_only'] = True
                record['exit_lookup'] = 'failed'
                record['exit_ip_only'] = False
                record.pop('exit_ip', None)
                record['exit_rejection'] = UNKNOWN
                continue
            if (reason == UNKNOWN and self.verification == 'optional' and not observed
                    and record.get('connected') and not record.get('connectivity_skipped')
                    and not record.get('exit_only') and not any(ip for row in samples for ip in row)
                    and not current and not record.get('trace_ip')):
                record['exit_unverified'] = True
                record.pop('exit_ip', None)
                self._bind_country(record, None, False)
                continue
            if reason:
                record['exit_rejection'] = reason
            else:
                if CN_SITES[0] in record.get('exit_site_stats', {}) and repeated_sources(
                        [row[:len(SITES) + len(CN_SITES)] for row in samples], self.local_ip) and ':' not in observed[0]:
                    record['cn_exit_recovered'] = True
                probed_ip = record.get('exit_ip')
                if probed_ip not in observed:
                    record['exit_ip'] = observed[0]
                rebound = probed_ip is not None and probed_ip != record['exit_ip']
                mismatch = record.get('purity_ip_mismatch') or record.get('purity_mismatch_ip')
                split = record.get('cf_warp_split_ip')
                local_front = (not record.get('front_key') and observed == [self.local_ip]
                               and _confirmed_local_front(proxy, samples, self.local_ip))
                if local_front:
                    record['confirmed_local_front'] = True
                self._bind_country(record, probed_ip, mismatch, local_front=local_front)
                if rebound or mismatch or (split and not probed_ip):
                    for stale_key in (
                        'score', 'measured', 'score_source', 'match', 'ippure_url', '_dual_result',
                        'is_residential', 'is_broadcast', 'asn', 'as_organization', 'network_source',
                        'attr_status', 'attr_checked_at', 'attr_expires_at', 'attr_error_reason',
                        'ip_family', 'rate_limited', 'score_cooldown', 'score_failures',
                    ):
                        record.pop(stale_key, None)
                    if mismatch:
                        # The response belongs to another exit, but the reason is still valid.
                        record['attr_status'] = 'ip_mismatch'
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


def _format_delay(value) -> str:
    if value is None or value == float('inf'):
        return 'inf'
    return f'{int(round(value))}ms'


def _tie_break_basis(winner_rec: dict, winner_cid: str, peer_rec: dict, peer_cid: str,
                     prev_winners: set[str]) -> str:
    w_exit_only = bool(winner_rec.get('exit_only'))
    p_exit_only = bool(peer_rec.get('exit_only'))
    if w_exit_only and p_exit_only:
        w_succ = int(winner_rec.get('exit_successes', 0) or 0)
        p_succ = int(peer_rec.get('exit_successes', 0) or 0)
        if w_succ != p_succ:
            return f'exit_successes:{w_succ}>{p_succ}'
        w_ms = winner_rec.get('exit_elapsed_ms', float('inf'))
        p_ms = peer_rec.get('exit_elapsed_ms', float('inf'))
        if w_ms != p_ms:
            return f'exit_elapsed:{_format_delay(w_ms)}<{_format_delay(p_ms)}'
    else:
        w_att = winner_rec.get('connectivity_attempts') or 0
        w_succ = int(winner_rec.get('connectivity_successes', 0) or 0)
        w_rate = w_succ / w_att if w_att else -1
        p_att = peer_rec.get('connectivity_attempts') or 0
        p_succ = int(peer_rec.get('connectivity_successes', 0) or 0)
        p_rate = p_succ / p_att if p_att else -1
        if w_rate != p_rate:
            return f'success_rate:{w_succ}/{w_att}>{p_succ}/{p_att}'
        w_delay = winner_rec.get('delay_ms') or float('inf')
        p_delay = peer_rec.get('delay_ms') or float('inf')
        if w_delay != p_delay:
            return f'delay:{_format_delay(w_delay)}<{_format_delay(p_delay)}'
    if (winner_cid in prev_winners) and (peer_cid not in prev_winners):
        return 'prev_winner'
    return 'config_id'


def exit_group_key(protocol, exit_ip, cid, mode, entry):
    if not exit_ip:
        return f'unverified|{cid}'
    base = f'{protocol.lower()}|{exit_ip}'
    return f'{base}|{entry}' if mode == 'entry_subnet' else base


def select_exit_winners(ranked_ids, entries, mode, limit):
    """Take distinct routes first, then fill remaining slots in quality order."""
    if type(limit) is not int or limit <= 1:
        return ranked_ids[:1], set()
    if mode == 'entry_subnet':
        return ranked_ids[:limit], set()
    chosen = ranked_ids[:1]
    seen = {entries[chosen[0]]}
    for cid in ranked_ids[1:]:
        entry = entries[cid]
        if entry and entry not in seen:
            chosen.append(cid)
            seen.add(entry)
            if len(chosen) == limit:
                break
    diverse = set(chosen[1:])
    if len(chosen) < limit:
        remaining = [cid for cid in ranked_ids[1:] if cid not in diverse]
        chosen.extend(remaining[:limit - len(chosen)])
    return chosen, diverse


def best_per_exit(proxies, records, rejected, *,
                  prev_winners: set[str] | None = None,
                  decisions_out: dict | None = None,
                  dedup_mode: str = 'exit_protocol',
                  max_per_exit: int = 1):
    entries = {}
    prev_set = set(prev_winners) if prev_winners else set()
    groups: dict[str, list[tuple[dict, dict, str, str]]] = {}
    meta: list[tuple[dict, str, str, str]] = []
    for proxy in proxies:
        key = dedup_key(proxy)
        cid = config_id(proxy)
        record = records.get(key, {})
        raw_exit = record.get('exit_ip')
        exit_ip = raw_exit.strip() if isinstance(raw_exit, str) else ''
        entries[cid] = entry_route_group(proxy)
        gkey = exit_group_key(str(proxy.get('type', '')), exit_ip, cid, dedup_mode, entries[cid])
        groups.setdefault(gkey, []).append((proxy, record, cid, exit_ip))
        meta.append((proxy, cid, gkey, exit_ip))

    winners_by_group: dict[str, list[dict]] = {}
    for gkey, items in groups.items():
        ranked = sorted(
            items,
            key=lambda item: (*quality(item[1]), 0 if item[2] in prev_set else 1, item[2]),
        )
        by_id = {item[2]: item for item in ranked}
        chosen, diverse_cids = select_exit_winners(list(by_id), entries, dedup_mode, max_per_exit)
        winners = [by_id[cid] for cid in chosen]
        standbys = [item for item in ranked if item[2] not in chosen]

        w_proxy, w_rec, w_cid, _w_ip = winners[0]
        winners_by_group[gkey] = [item[0] for item in winners]
        if decisions_out is not None:
            for rank, (_proxy, rec, cid, _ip) in enumerate(winners):
                if rank == 0:
                    if len(ranked) == 1:
                        basis = 'sole_candidate'
                    elif standbys:
                        basis = _tie_break_basis(w_rec, w_cid, standbys[0][1], standbys[0][2], prev_set)
                    else:
                        basis = _tie_break_basis(w_rec, w_cid, winners[1][1], winners[1][2], prev_set)
                else:
                    basis = 'entry_diversity' if cid in diverse_cids else 'multi_winner'
                decisions_out[cid] = {
                    'exit_group_key': gkey,
                    'decision_role': 'winner',
                    'standby_rank': 0,
                    'winner_config_id': cid,
                    'tie_break_basis': basis,
                    'group_size': len(ranked),
                }
            for offset, (_proxy, rec, cid, _ip) in enumerate(standbys, start=1):
                decisions_out[cid] = {
                    'exit_group_key': gkey,
                    'decision_role': 'standby',
                    'standby_rank': offset,
                    'winner_config_id': w_cid,
                    'tie_break_basis': _tie_break_basis(w_rec, w_cid, rec, cid, prev_set),
                    'group_size': len(ranked),
                }

    kept = []
    for proxy, cid, gkey, exit_ip in meta:
        group_winners = winners_by_group[gkey]
        if any(proxy is winner for winner in group_winners):
            kept.append(proxy)
        else:
            primary = group_winners[0]
            protocol = str(proxy.get('type', '')).lower()
            address = exit_ip or f'unverified|{cid[:12]}'
            rejected.append(f"{proxy['name']} · {protocol} {address} → 保留 {primary['name']}")
    return kept


def removed(before, after):
    retained = {dedup_key(proxy) for proxy in after}
    return [proxy['name'] for proxy in before if dedup_key(proxy) not in retained]
