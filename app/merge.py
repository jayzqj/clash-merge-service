"""Merge + dedup + purity ordering.

Dedup key (per spec): server + port + password/UUID/path identity
fields. It must NOT be server+port alone: real subscriptions contain
several nodes sharing one server+port (e.g. Los Angeles 1/2, Tokyo
1-3, several vless nodes on one Cloudflare IP) and port-only dedup
would delete live nodes. The key is implemented as the whole proxy
dict minus ``name`` — see ``dedup_key`` for why a fixed field list
is not enough (vless nodes on a shared IP differ only in
``servername`` / ``ws-opts``).

Renaming: only ever appends a suffix to resolve a name clash; it
never rewrites the original name, so grouping keywords (静态, 家宽,
IEPL, country/region names, racknerd) are always preserved.
``prefix_purity_names`` additionally prepends the measured purity
score (``"{score}%-{name}"``) after the purity round; the prefix is
only a display prefix — every grouping regex in the ini searches
the name (``.*`` / substring match), so a leading ``"5%-"`` cannot
break group matching. Unmeasured nodes keep their original name
(no score to show); final names are de-duplicated again in case
two same-name nodes share one score.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import re

from app.names import country_allowed, country_from_name, initial_country_decision, resolved_country

IP_RE = re.compile(r"(\d+\.\d+\.\d+\.\d+)\s*$")
_NUMERIC_LABEL = re.compile(r"(?:0x[0-9a-f]*|[0-9]+)")


def internal_server(server: str) -> bool:
    """True when ``server`` is a LITERAL internal address (security
    review S6). A subscription node whose server points at the box
    itself or the LAN (e.g. ``127.0.0.1``, ``10.x``, ``::1``, or a
    non-standard numeric form like ``2130706433``) would, during the
    purity round, make mihomo open a connection to that address — a
    port scan of the VPS by proxy — and would then be published to
    clients. Names are NOT resolved here (that needs DNS and belongs to
    the fetch path); only literals are judged, matching
    ``fetcher.internal_host``."""
    host = (server or "").strip().strip("[]").rstrip(".").lower()
    if not host:
        return False  # a node with no server is dropped elsewhere
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        # Dotted all-numeric forms (2130706433, 0x7f.1) resolve to IPs.
        # Numeric forms (2130706433, 0x7f.1, 0177.0.0.1) resolve to IPs
        # too; a label of all-digits/hex is numeric, a real hostname has
        # at least one non-numeric label. Matches fetcher.internal_host.
        if all(_NUMERIC_LABEL.fullmatch(label) for label in host.split(".")):
            return True
        return False  # a real hostname: not judged here
    return not address.is_global or address.is_multicast


def unique_name(base: str, used: set[str]) -> str:
    """``base`` if free, else ``base (2)``, ``base (3)``... checking the
    name actually produced, so a node that is literally called
    ``HK (2)`` can never collide with a generated suffix."""
    if base not in used:
        return base
    index = 2
    while f"{base} ({index})" in used:
        index += 1
    return f"{base} ({index})"


def dedup_key(proxy: dict) -> str:
    """Identity of a node = every connection field except its display
    name (and dialer-proxy, which is injected later).

    The spec's key is "server + port + password/UUID/path and other
    identity fields". A fixed field list is not enough: verified
    2026-11-12 against the live subscriptions, the vless nodes sharing
    one Cloudflare IP differ ONLY in ``servername`` and
    ``ws-opts.path``/``Host`` — a key of server+port+uuid+top-level
    ``path`` would wrongly collapse 10 distinct nodes into 1 (their
    ws path lives in ``ws-opts``, not ``path``). Conversely the
    hysteria2 nodes sharing a server+port (LA 1/2, Tokyo 1-3) are
    byte-identical in every field except ``name`` — same password,
    sni and fingerprint — i.e. the same endpoint listed twice, so
    they correctly collapse to one node under this key as well as
    under the spec's key. Whole-dict-minus-name is the only key that
    gets both cases right; over-dedup kills live nodes, under-dedup
    only leaves a redundant entry, so the key errs toward keeping."""
    ident = {k: v for k, v in proxy.items()
             if k not in ("name", "dialer-proxy")}
    return json.dumps(ident, sort_keys=True, ensure_ascii=False, default=str)


def config_id(proxy: dict) -> str:
    """Irreversible SHA-256 identity digest safe for DB, logs, and APIs."""
    return hashlib.sha256(dedup_key(proxy).encode("utf-8")).hexdigest()


def _exit_identity_id(proxy: dict) -> str:
    """Matches ExitHistory.identity(proxy) without importing fixed_exit."""
    stripped = {k: v for k, v in proxy.items()
                if k not in ("sub_tag", "x-toolall-mihomo")}
    return hashlib.sha256(dedup_key(stripped).encode("utf-8")).hexdigest()


def _mask_server(server: object, port: object) -> str:
    raw = str(server or "").strip()
    # Drop any accidental userinfo, query string, or fragment.
    if "@" in raw:
        raw = raw.rsplit("@", 1)[-1]
    for sep in ("?", "#"):
        if sep in raw:
            raw = raw.split(sep, 1)[0]
    host = raw.strip().strip("[]").rstrip(".")
    port_text = ""
    if port not in (None, "", 0):
        try:
            port_num = int(port)
            if 1 <= port_num <= 65535:
                port_text = f":{port_num}"
        except (TypeError, ValueError):
            pass
    if not host:
        return ""
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        if "/" in host:
            host = host.split("/", 1)[0]
        return f"{host}{port_text}"[:128]
    if addr.version == 4:
        parts = str(addr).split(".")
        return f"{parts[0]}.{parts[1]}.*.*{port_text}"
    exploded = addr.exploded.split(":")
    return f"{exploded[0]}:{exploded[1]}::*{port_text}"


def safe_config_summary(proxy: dict) -> dict:
    """Non-sensitive identity summary safe for persistence and API responses."""
    protocol = str(proxy.get("type") or "").strip().lower()[:32]
    network = proxy.get("network")
    if isinstance(network, str) and network.strip():
        transport = network.strip().lower()[:32]
    elif isinstance(proxy.get("ws-opts"), dict):
        transport = "ws"
    elif isinstance(proxy.get("grpc-opts"), dict):
        transport = "grpc"
    elif isinstance(proxy.get("h2-opts"), dict):
        transport = "h2"
    elif isinstance(proxy.get("http-opts"), dict):
        transport = "http"
    else:
        transport = None
    return {
        "config_id": config_id(proxy),
        "exit_identity_id": _exit_identity_id(proxy),
        "protocol": protocol,
        "server_masked": _mask_server(proxy.get("server"), proxy.get("port")),
        "transport": transport,
    }


def expected_ip(proxy: dict) -> str | None:
    """IP a node is expected to exit from: trailing IP in its name,
    else its server if the server itself is an IP. Nodes are
    identified by IP, never by country label (labels drift between
    runs; the old task once missed AU for exactly this reason)."""
    m = IP_RE.search(str(proxy.get("name", "")))
    if m:
        return m.group(1)
    server = str(proxy.get("server", ""))
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", server):
        return server
    return None


def merge_proxies(sources: list[tuple[str, list[dict]]],
                  trusted: frozenset[str] | set[str] = frozenset(),
                  included_countries: frozenset[str] | set[str] = frozenset(),
                  source_ids: dict[str, list[str]] | None = None, review=None) -> tuple[list[dict], dict]:
    """Merge proxies from ``[(source_id, proxies), ...]``.

    Keep unlabeled nodes pending an exit lookup. Prefer a matching label
    over an unknown duplicate. Same-name/different-identity
    nodes get a `` (n)`` suffix appended, keywords intact.

    ``trusted`` holds source ids whose nodes may point at the box or the
    LAN: nodes the admin entered directly (share links / YAML) and local
    subscription URLs. Only nodes from a remote provider are excluded by
    ``internal_server`` (security review S6).
    """
    merged: list[dict] = []
    candidates: dict[str, tuple[dict, str | None]] = {}
    used_names: set[str] = set()
    stats = {"total_in": 0, "country_excluded": 0, "country_unknown": 0,
             "dedup_removed": 0, "renamed": 0, "initial_rejections": {"地区初筛": [], "内网地址": [], "配置重复": []},
             "internal_server_excluded": 0, "internal_server_names": []}
    for source_id, proxies in sources:
        for p in proxies:
            stats["total_in"] += 1
            allowed, country = initial_country_decision(str(p.get("name", "")), included_countries)
            if not allowed:
                stats["country_excluded"] += 1
                stats["initial_rejections"]["地区初筛"].append(str(p.get('name', '')))
                if review is not None:
                    review.add('地区初筛', p)
                continue
            if country is None:
                stats["country_unknown"] += 1
            if source_id not in trusted and internal_server(str(p.get("server", ""))):
                stats["internal_server_excluded"] += 1
                stats["initial_rejections"]["内网地址"].append(str(p.get('name', '')))
                if review is not None:
                    review.add('内网地址', p)
                if len(stats["internal_server_names"]) < 50:
                    stats["internal_server_names"].append(str(p.get("name", ""))[:80])
                continue
            key = dedup_key(p)
            if source_ids is not None:
                origins = source_ids.setdefault(key, [])
                if source_id not in origins:
                    origins.append(source_id)
            if key in candidates:
                stats["dedup_removed"] += 1
                dropped = p if not country or candidates[key][1] else candidates[key][0]
                stats["initial_rejections"]["配置重复"].append(str(dropped.get('name', '')))
                if review is not None:
                    review.add('配置重复', dropped)
                if not country or candidates[key][1]:
                    continue
            candidates[key] = (p, country)
    for proxy, _ in candidates.values():
        node = copy.deepcopy(proxy)
        node.pop("dialer-proxy", None)
        name = str(node.get("name", ""))
        final = unique_name(name, used_names)
        if final != name:
            stats["renamed"] += 1
        node["name"] = final
        used_names.add(final)
        merged.append(node)
    stats["country_kept"] = stats["total_in"] - stats["country_excluded"]
    stats["internal_server_kept"] = stats["country_kept"] - stats["internal_server_excluded"]
    stats["dedup_kept"] = len(merged)
    return merged, stats


def filter_by_country(proxies: list[dict], records: dict, included: set[str],
                      custom_front_key: str | None = None) -> tuple[list[dict], dict]:
    """Review connected nodes, including exempt nodes, before applying score thresholds."""
    kept = []
    stats = {"country_recovered": 0, "country_corrected": 0,
             "country_unresolved": 0, "country_not_selected": 0}
    for proxy in proxies:
        key = dedup_key(proxy)
        name = str(proxy.get("name", ""))
        country = resolved_country(name, records.get(key, {}))
        if not country_allowed(country, included):
            stats["country_not_selected" if country else "country_unresolved"] += 1
            if key == custom_front_key:
                stats["custom_front_country_excluded"] = 1
            continue
        advertised = country_from_name(name)
        if not advertised:
            stats["country_recovered"] += 1
        elif advertised != country:
            stats["country_corrected"] += 1
        kept.append(proxy)
    stats["country_review_kept"] = len(kept)
    stats["country_review_excluded"] = len(proxies) - len(kept)
    return kept, stats


def sort_by_purity(proxies: list[dict], purity: dict) -> list[dict]:
    """Order current/cached scores ascending, then nodes with no score.
    Optional threshold filtering is handled separately by the pipeline."""
    def sort_key(item: tuple[int, dict]):
        idx, p = item
        rec = purity.get(dedup_key(p))
        if rec and rec.get("score") is not None:
            return (int(rec.get("score_source") == "ipquery_fallback"), rec["score"], idx)
        return (2, 0, idx)
    return [p for _i, p in sorted(enumerate(proxies), key=sort_key)]


def prefix_purity_names(proxies: list[dict], purity: dict, *, settings=None, reserved=()) -> tuple[list[dict], dict]:
    """Prepend IPPure fraudScore to each node's display name:
    ``"日本02 三网高速"`` with fraudScore 5 becomes ``"5% 日本02 三网高速"``.

    Stage 1: CF risk and IG Bot Score prefixes are retired from the main flow.
    """
    stats = {"purity_prefixed": 0, "unmeasured_kept": 0, "purity_reused": 0}
    settings = settings or {}
    show_purity = settings.get("purity_enabled", True) and settings.get("purity_attr_mode", "shadow") != "exit_only"
    used_names = set(reserved)
    out: list[dict] = []
    for p in proxies:
        node = copy.deepcopy(p)
        rec = purity.get(dedup_key(p))
        purity_score = rec.get("score") if rec else None
        has_purity = show_purity and type(purity_score) is int and 0 <= purity_score <= 100
        if has_purity:
            source = "Q" if rec.get("score_source") == "ipquery_fallback" else ""
            node["name"] = f"{source}{purity_score}% {node.get('name', '')}"
            stats["purity_prefixed"] += 1
            if rec.get("score_source") in ("history", "expired_cache"):
                stats["purity_reused"] += 1
        elif show_purity:
            stats["unmeasured_kept"] += 1
        node["name"] = unique_name(str(node.get("name", "")), used_names)
        used_names.add(node["name"])
        out.append(node)
    return out, stats
