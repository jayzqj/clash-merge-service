"""Mark active fronts and append verified IPs after grouping; update all node references."""
import asyncio
import ipaddress
import logging
import re
import socket
from collections import Counter
from app.fetcher import FetchError
from app.fixed_exit import public_ip
from app.merge import dedup_key, expected_ip
from app.dialer import DEFAULT_BACKEND_KEYWORDS
from app.groups import front_usage
from app.names import (CC_TO_CN, EXIT_MARKER_RX, FRONT_MARKER_RX, SCORE_PREFIX,
                       RACKNERD_LABELS, UNKNOWN_EXIT, country_from_name, flag_for_cc,
                       has_country_flag, is_racknerd, mark_rotation, parse_score, strip_front_marker)

log = logging.getLogger(__name__)

# mihomo built-in outbounds; a proxy must not take one of these names.
BUILTIN_OUTBOUNDS = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"}


def show_risk_score(cfg):
    return cfg.data.get("purity_enabled", True) and cfg.purity_attr_mode != "exit_only"


def subscription_names(doc, show_score):
    """Number all nodes before protocol filtering so both clients share the same IDs."""
    used = BUILTIN_OUTBOUNDS | {g["name"] for g in doc.get("proxy-groups", [])}
    counts = Counter()
    mapping = {}
    for proxy in doc["proxies"]:
        old = proxy["name"]
        code = country_from_name(old) if has_country_flag(old) else None
        region = f"{flag_for_cc(code)} {CC_TO_CN.get(code, code)}" if code else UNKNOWN_EXIT
        score = parse_score(old)
        prefix = ""
        if show_score:
            prefix = f"{score}% " if score is not None else "?% "
        tail = old.rsplit(" ", 1)[-1]
        try:
            ipaddress.ip_address(tail)
        except ValueError:
            tail = ""
        rotation = EXIT_MARKER_RX.search(old)
        icons = []
        if is_racknerd(proxy):
            protocol = next((label for label in RACKNERD_LABELS.values() if label in old),
                            str(proxy.get("type", "")).upper())
            icons.append(protocol)
        if FRONT_MARKER_RX.search(old):
            icons.append("🚪")
        if rotation:
            icons.append(rotation.group().strip())
        if not tail:
            icons.append("❓")
        suffix = " ".join([*icons, tail]).strip()
        while True:
            counts[region] += 1
            name = f"{prefix}{region}{counts[region]:02d} {suffix}".rstrip()
            if name not in used:
                break
        mapping[old] = name
        used.add(name)
    return mapping


def subscription_document(doc, show_score):
    """Keep source keywords in the private document used to reapply ini filters."""
    mapping = subscription_names(doc, show_score)
    result = dict(doc, proxies=[dict(p, name=mapping[p["name"]]) for p in doc["proxies"]])
    if "proxy-groups" in doc:
        result["proxy-groups"] = [dict(group) for group in doc["proxy-groups"]]
    _rename_references(result, mapping)
    return result


def _rename_references(doc, mapping):
    for proxy in doc["proxies"]:
        if proxy.get("dialer-proxy") in mapping:
            proxy["dialer-proxy"] = mapping[proxy["dialer-proxy"]]
    for group in doc.get("proxy-groups", []):
        if "proxies" in group:
            group["proxies"] = [mapping.get(name, name) for name in group["proxies"]]


def ipv4(value):
    try:
        address = ipaddress.ip_address(str(value))
        return str(address) if address.version == 4 else None
    except ValueError:
        return None


async def append_ipv4_names(doc, records, *, backend_keywords=DEFAULT_BACKEND_KEYWORDS, backend_keys=None):
    semaphore = asyncio.Semaphore(8)
    cache = {}

    async def resolve(host):
        async with semaphore:
            try:
                answers = await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(
                    host, None, family=socket.AF_INET, type=socket.SOCK_STREAM), timeout=3)
                return answers[0][4][0] if answers else None
            except (OSError, asyncio.TimeoutError):
                return None

    async def address(p):
        rec = records.get(dedup_key(p), {})
        if rec.get('exit_unverified'):
            return None
        # A current measured exit is more informative than a CDN entry address.
        value = public_ip(rec.get('exit_ip')) or ipv4(rec.get('exit_ip'))
        value = value or ipv4(expected_ip(p)) or ipv4(p.get("server"))
        if value: return value
        host = str(p.get("server", ""))
        try:
            ipaddress.ip_address(host)
            return None  # IPv6 literal: do not append it or resolve it.
        except ValueError:
            pass
        if host not in cache: cache[host] = asyncio.create_task(resolve(host))
        return await cache[host]

    nodes = doc.get("proxies", [])
    front_counts = front_usage(nodes, backend_keywords=backend_keywords, backend_keys=backend_keys)
    old_names = [p["name"] for p in nodes]
    if len(set(old_names)) != len(old_names):
        # Earlier steps guarantee unique names. If that ever breaks, the
        # name -> name mapping below would silently drop a node from its
        # groups, so fail the round loudly instead.
        seen, dups = set(), []
        for name in old_names:
            if name in seen and name not in dups:
                dups.append(name)
            seen.add(name)
        raise FetchError("names", "节点名称重复：" + "、".join(dups[:5]))
    # Names a proxy may not take: groups and built-ins. References to them
    # in groups / dialer-proxy keep pointing at the group or built-in.
    reserved = BUILTIN_OUTBOUNDS | {str(g.get("name", "")) for g in doc.get("proxy-groups", [])}
    addresses = await asyncio.gather(*(address(p) for p in nodes))
    mapping, used, conflicts = {}, set(reserved), 0
    for p, ip in zip(nodes, addresses):
        old = p["name"]
        base = strip_front_marker(old)
        base = re.sub(r"\s+\d+\.\d+\.\d+\.\d+$", "", base) if ip else base
        head, _, tail = base.rpartition(' ')
        if ip and head and ':' in tail and public_ip(tail):
            base = head
        record = records.get(dedup_key(p), {})
        if record.get('dynamic_exit_passed'):
            base = mark_rotation(EXIT_MARKER_RX.sub('', base).strip(), record['exit_rotation'])
        if front_counts[old]:
            score = SCORE_PREFIX.match(base)
            offset = score.end() if score else 0
            base = base[:offset] + f"【本轮前置-{front_counts[old]}】 " + base[offset:]
        name = f"{base} {ip}" if ip else base
        index = 2
        while name in used:
            name = f"{base} ({index})" + (f" {ip}" if ip else "")
            index += 1
        used.add(name)
        if old in reserved:
            conflicts += 1
            log.warning("node name %r equals a group or built-in name; renamed to %r", old, name)
        else:
            mapping[old] = name
        p["name"] = name
    _rename_references(doc, mapping)
    return {"ipv4_named": sum(bool(ip and ':' not in ip) for ip in addresses),
            "ipv6_named": sum(bool(ip and ':' in ip) for ip in addresses),
            "ipv4_unavailable": sum(ip is None for ip in addresses),
            "name_conflicts_renamed": conflicts}
