"""Current-round connectivity is mandatory; score history cannot override it."""
import ipaddress

from app.merge import dedup_key
from app.dialer import DEFAULT_BACKEND_KEYWORDS, is_backend, is_udp


def ensure_ipv6_entries(doc):
    """A template must not disable the IPv6 entry addresses we just verified.

    Keep DNS policy unchanged: IPv6 proxy entries and resolving target domains
    to IPv6 are separate choices. IPv4-only outputs keep the template's setting.
    """
    required = 0
    for p in doc.get("proxies", []):
        try:
            literal_ipv6 = ipaddress.ip_address(str(p.get("server", "")).strip("[]")).version == 6
        except ValueError:
            literal_ipv6 = False
        if literal_ipv6 or p.get("ip-version") in ("ipv6", "ipv6-prefer"):
            required += 1
    if required:
        doc["ipv6"] = True
    return {"ipv6_entry_nodes": required, "ipv6_enabled_for_entries": bool(required)}


def filter_connected(proxies, results):
    kept = [p for p in proxies if results.get(dedup_key(p), {}).get("connected") is True]
    failures = [{"name": p.get("name", ""),
                 "reason": results.get(dedup_key(p), {}).get("connectivity_error", "本轮未完成连通验证")}
                for p in proxies if results.get(dedup_key(p), {}).get("connected") is not True]
    return kept, {"connectivity_total": len(proxies), "connectivity_passed": len(kept),
                  "connectivity_excluded": len(proxies) - len(kept), "connectivity_failures": failures}


def _front_names(proxies, backend_keywords, backend_keys):
    return {dedup_key(p): p["name"] for p in proxies
            if not is_backend(p, backend_keywords, backend_keys)}


def retain_chain_dependencies(proxies, results, *, backend_keywords=DEFAULT_BACKEND_KEYWORDS, backend_keys=None):
    fronts = _front_names(proxies, backend_keywords, backend_keys)
    kept = []
    for p in proxies:
        key = dedup_key(p)
        if key not in fronts and not is_udp(p):
            front = results.get(key, {}).get("front_key")
            if front not in fronts:
                continue
        kept.append(p)
    return kept, len(proxies) - len(kept)


def pin_tested_chains(proxies, results, *, backend_keywords=DEFAULT_BACKEND_KEYWORDS, backend_keys=None):
    names = _front_names(proxies, backend_keywords, backend_keys)
    chains = []
    for p in proxies:
        key = dedup_key(p)
        if key not in names and not is_udp(p):
            rec = results.get(key, {})
            front = names.get(rec.get("front_key"))
            if not front:
                raise ValueError("后置节点缺少本轮已测通的前置")
            p["dialer-proxy"] = front
            chains.append({"node": p["name"], "front": front})
    return chains
