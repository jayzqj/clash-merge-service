"""Apply the user's subconverter remote config (ini) locally.

Why local, not a remote /sub call (spec ambiguity, decided here):
the spec's pipeline is fetch -> merge -> convert via
``/sub?target=clash&url=<source>&config=<ini>`` -> inject dialer-proxy.
But ``url=`` must be a URL the remote subconverter server can fetch,
and the merged intermediate file only exists on the VPS — there is no
public URL for it, and the final public URL is the *output* of the
pipeline, so it cannot also be the input. Calling the remote service
with the final URL as input would be circular.

Decision (v1 default): parse the ini in-process and generate the
Clash document from it — ``custom_proxy_group`` definitions (name
regexes / group references), ``ruleset`` lines (rule-providers +
rules), ``clash_rule_base`` (base template), ``exclude_remarks``.
This produces exactly what the remote call would produce for these
inputs, without a circular fetch. The remote path is kept as an
opt-in: set ``use_remote_subconverter=true`` AND
``merged_public_url`` (a publicly reachable URL of the merged
intermediate file) and the pipeline will call the remote service
instead; see ``remote_convert``.

Ini facts verified 2026-11-12 (live fetch of the ini):
- ``custom_proxy_group`` lines are backtick-separated:
  ``name`type`regex-or-[]Group`...`test-url`interval,timeout,tolerance``.
  Some group names are split across two physical lines in the file
  (e.g. the 🚪 ISP front group, 🇯🇵 日本分组), so logical lines are
  re-joined before parsing.
- ``ruleset=GROUP,URL,interval`` for http lists and
  ``ruleset=GROUP,[]GEOSITE,xxx`` / ``[]GEOIP,xxx`` / ``[]FINAL``.
- ``clash_rule_base`` points at base_jay.yaml; it is fetched and
  used as the document template.
- ``exclude_remarks=(...)`` drops nodes whose names match.
- The backend groups 🎯 ISP链式后置分组 / 🎯 链式代理后置分组 are
  ``select []REJECT`` placeholders in the ini; they are filled with
  backend node names by ``app.dialer.fill_backend_groups`` after
  conversion, not here.
"""
from __future__ import annotations

import hashlib
import logging
import re
import time
from dataclasses import dataclass, field
from urllib.parse import quote

import httpx
import yaml

from app.fetcher import FetchError
from app.names import EXIT_MARKER_RX, is_racknerd, strip_front_marker, strip_score_prefix

log = logging.getLogger(__name__)

KNOWN_DIRECTIVES = ("[", ";", "#", "ruleset=", "custom_proxy_group=",
                    "enable_rule_generator=", "overwrite_original_rules=",
                    "clash_rule_base=", "exclude_remarks=")
# Any "key=" line (ASCII identifier) starts a new logical line, even
# directives this parser does not know (e.g. ``add_emoji=``,
# ``rename_node=``) — they must never be glued onto the previous line.
_DIRECTIVE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

# subconverter ruleset URL prefixes -> (behavior, format) of the
# resulting Mihomo rule-provider. A plain URL is a Surge-style
# classical list (plain text).
RULESET_PREFIXES = {
    "clash-domain:": ("domain", "yaml"),
    "clash-ipcidr:": ("ipcidr", "yaml"),
    "clash-classic:": ("classical", "yaml"),
    "surge:": ("classical", "text"),
}
# Group types that need a health-check url/interval in Mihomo.
_TESTED_GROUP_TYPES = ("url-test", "fallback", "load-balance")


@dataclass
class IniGroup:
    name: str
    type: str  # select | url-test
    refs: list[str] = field(default_factory=list)      # []Group entries
    policies: list[str] = field(default_factory=list)  # DIRECT / REJECT
    regexes: list[str] = field(default_factory=list)
    url: str = ""
    interval: int = 300
    tolerance: int = 100


@dataclass
class IniRuleset:
    group: str
    kind: str  # http | geosite | geoip | final | inline
    url: str = ""
    arg: str = ""
    no_resolve: bool = False
    interval: int = 3600
    behavior: str = "classical"
    fmt: str = "text"


@dataclass
class IniData:
    groups: list[IniGroup] = field(default_factory=list)
    rulesets: list[IniRuleset] = field(default_factory=list)
    exclude_regex: str = ""
    base_url: str = ""
    enable_rule_generator: bool = True
    overwrite_original_rules: bool = True


def join_logical_lines(text: str) -> list[str]:
    """Re-join ini lines split mid-value (group names spanning lines).

    A physical line is a continuation of the previous one only if it
    is not blank, not a comment (``;`` / ``#``), not a section header
    and does not look like a ``key=`` directive."""
    logical: list[str] = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip():
            continue
        stripped = line.lstrip()
        starts_new = (stripped.startswith(KNOWN_DIRECTIVES)
                      or bool(_DIRECTIVE_RE.match(stripped)))
        if logical and not starts_new:
            # Continuation of the previous logical line (a split name).
            logical[-1] += stripped
        else:
            logical.append(stripped)
    return logical


def _classify_field(group: IniGroup, f: str) -> None:
    if f.startswith("[]"):
        ref = f[2:]
        if ref:
            group.refs.append(ref)
    elif f in ("DIRECT", "REJECT"):
        group.policies.append(f)
    elif f.startswith("http://") or f.startswith("https://"):
        group.url = f
    elif re.fullmatch(r"\d+(,\d*){0,2}", f):
        # interval[,timeout][,tolerance]; empty slots allowed ("300,,50").
        # Two fields = interval,timeout (subconverter order): the
        # timeout is NOT a tolerance, tolerance keeps its default.
        nums = f.split(",")
        group.interval = int(nums[0])
        if len(nums) == 3 and nums[2]:
            group.tolerance = int(nums[2])
    elif f:
        group.regexes.append(f)


def _parse_ruleset(body: str) -> IniRuleset | None:
    parts = [p.strip() for p in body.split(",")]
    if len(parts) < 2:
        return None
    group, second = parts[0], parts[1]
    if second.startswith("[]"):
        kind_arg = second[2:]
        upper = kind_arg.upper()
        if upper == "GEOSITE" or upper == "GEO-SITE":
            return IniRuleset(group=group, kind="geosite",
                              arg=parts[2] if len(parts) > 2 else "")
        if upper == "GEOIP" or upper == "GEO-IP":
            return IniRuleset(group=group, kind="geoip",
                              arg=parts[2] if len(parts) > 2 else "",
                              no_resolve="no-resolve" in parts)
        if upper in ("FINAL", "MATCH"):
            return IniRuleset(group=group, kind="final")
        if not kind_arg:
            return None
        # Inline rule, e.g. "[]DOMAIN-SUFFIX,example.com" or
        # "[]IP-CIDR,1.2.3.0/24,no-resolve" -> "TYPE,arg,GROUP[,no-resolve]".
        args = [p for p in parts[2:] if p and p != "no-resolve"]
        return IniRuleset(group=group, kind="inline", url=kind_arg,
                          arg=",".join(args),
                          no_resolve="no-resolve" in parts[2:])
    url = second
    behavior, fmt = "classical", "text"
    for prefix, (b, f) in RULESET_PREFIXES.items():
        if url.startswith(prefix):
            url = url[len(prefix):]
            behavior, fmt = b, f
            break
    if not (url.startswith("http://") or url.startswith("https://")):
        log.warning("converter: unsupported ruleset source %r, skipped", second)
        return None
    interval = 3600
    if len(parts) > 2:
        try:
            interval = int(parts[2])
        except ValueError:
            pass
    return IniRuleset(group=group, kind="http", url=url, interval=interval,
                      behavior=behavior, fmt=fmt)


def validate_remote_ini(text: str) -> None:
    if not text.strip() or text.lstrip().startswith("<"):
        raise FetchError("fetch", "远程 INI 为空或返回 HTML", kind="parse")
    ini = parse_ini(text)
    if ini.groups or ini.rulesets or ini.exclude_regex or ini.base_url:
        return
    if re.search(r"(?m)^\s*(?:enable_rule_generator|overwrite_original_rules)=\s*(?i:true|false)\s*$", text):
        return
    raise FetchError("fetch", "远程 INI 缺少可识别的配置", kind="parse")


def parse_ini(text: str) -> IniData:
    ini = IniData()
    for line in join_logical_lines(text):
        if line.startswith((";", "#", "[")):
            continue
        if line.startswith("custom_proxy_group="):
            body = line[len("custom_proxy_group="):]
            parts = body.split("`")
            if len(parts) < 2:
                continue
            group = IniGroup(name=parts[0].strip(),
                             type=parts[1].strip() or "select")
            for f in parts[2:]:
                _classify_field(group, f.strip())
            ini.groups.append(group)
        elif line.startswith("ruleset="):
            rs = _parse_ruleset(line[len("ruleset="):])
            if rs is not None:
                ini.rulesets.append(rs)
        elif line.startswith("exclude_remarks="):
            val = line[len("exclude_remarks="):].strip()
            if val.startswith("(") and val.endswith(")"):
                val = val[1:-1]
            ini.exclude_regex = val
        elif line.startswith("clash_rule_base="):
            ini.base_url = line[len("clash_rule_base="):].strip()
        elif line.startswith("enable_rule_generator="):
            ini.enable_rule_generator = "true" in line.lower()
        elif line.startswith("overwrite_original_rules="):
            ini.overwrite_original_rules = "true" in line.lower()
    return ini


_DUP_SUFFIX = re.compile(r" \(\d+\)$")
_IPV4_SUFFIX = re.compile(r"\s+\d+\.\d+\.\d+\.\d+$")


def exclude_match_name(name: str) -> str:
    """The name exclude_remarks is matched against: the NORMALIZED
    display name without the purity score prefix ("5% ") and the
    de-dup suffix (" (2)"). The pipeline's pre-filter matches the
    normalized name of each raw node (see pipeline.py), and the
    converter / reapply match final names through this function, so
    all three paths see the same string — an exclude word like
    "美国" or a ``^`` anchor gives the same result everywhere."""
    return _DUP_SUFFIX.sub("", strip_score_prefix(strip_front_marker(EXIT_MARKER_RX.sub('', name))))


def apply_exclude(proxies: list[dict], ini: IniData,
                  name_of=None) -> tuple[list[dict], int]:
    if not ini.exclude_regex:
        return proxies, 0
    try:
        rx = re.compile(ini.exclude_regex)
    except re.error as e:
        log.warning("converter: bad exclude_remarks regex: %s", e)
        return proxies, 0
    if name_of is None:
        def name_of(p):
            return exclude_match_name(str(p.get("name", "")))
    kept = []
    for proxy in proxies:
        name = name_of(proxy)
        if not (rx.search(name) or rx.search(_IPV4_SUFFIX.sub('', name))):
            kept.append(proxy)
    return kept, len(proxies) - len(kept)


def _matching_nodes(proxies: list[dict], regexes: list[str]) -> list[str]:
    out: list[str] = []
    for rx_text in regexes:
        try:
            rx = re.compile(rx_text)
        except re.error:
            log.warning("converter: bad group regex %r, skipped", rx_text)
            continue
        for p in proxies:
            name = str(p.get("name", ""))
            match_name = strip_front_marker(EXIT_MARKER_RX.sub('', name))
            if name not in out and (rx.search(match_name) or rx.search(_IPV4_SUFFIX.sub('', match_name))):
                out.append(name)
    return out


def build_proxy_groups(proxies: list[dict], ini: IniData) -> list[dict]:
    groups: list[dict] = []
    for g in ini.groups:
        members: list[str] = []
        for ref in g.refs:
            if ref not in members:
                members.append(ref)
        for name in _matching_nodes(proxies, g.regexes):
            if name not in members:
                members.append(name)
        for pol in g.policies:
            if pol not in members:
                members.append(pol)
        if not members:
            members = ["REJECT"]
        entry: dict = {"name": g.name, "type": g.type, "proxies": members}
        if g.type in _TESTED_GROUP_TYPES:
            entry["url"] = g.url or "https://cp.cloudflare.com/generate_204"
            entry["interval"] = g.interval
            if g.type == "url-test":
                entry["tolerance"] = g.tolerance
        groups.append(entry)
    return groups


def _provider_key(url: str) -> str:
    """Stable provider name derived from the URL: inserting or
    reordering rulesets in the ini no longer renames every provider
    (and re-downloads every list on the clients), and the same URL
    used twice maps to one provider."""
    return "rs-" + hashlib.sha1(url.encode("utf-8")).hexdigest()[:10]


def build_rules(ini: IniData) -> tuple[dict, list[str]]:
    """Returns (rule_providers, rules)."""
    providers: dict[str, dict] = {}
    rules: list[str] = []
    for rs in ini.rulesets:
        if rs.kind == "http":
            key = _provider_key(rs.url)
            providers.setdefault(key, {
                "type": "http", "behavior": rs.behavior,
                # Plain URLs are plain-text lists (one rule per line).
                # Without "format: text", Mihomo parses the file as
                # YAML by default and silently loads 0 rules — every
                # RULE-SET then matches nothing and traffic falls
                # through to MATCH. clash-*: prefixed sources are
                # Clash YAML providers (format yaml).
                "format": rs.fmt,
                "url": rs.url,
                "path": f"./rules/{key}.{'list' if rs.fmt == 'text' else 'yaml'}",
                "interval": rs.interval,
            })
            rules.append(f"RULE-SET,{key},{rs.group}")
        elif rs.kind == "inline":
            suffix = ",no-resolve" if rs.no_resolve else ""
            mid = f",{rs.arg}" if rs.arg else ""
            rules.append(f"{rs.url}{mid},{rs.group}{suffix}")
        elif rs.kind == "geosite":
            # Mihomo calls this rule type GEOSITE (no hyphen); the
            # Clash Premium / subconverter spelling GEO-SITE is rejected
            # by Mihomo ("unsupported rule type: GEO-SITE") and fails the
            # whole subscription on Clash Verge. Same for GEO-IP below.
            rules.append(f"GEOSITE,{rs.arg},{rs.group}")
        elif rs.kind == "geoip":
            suffix = ",no-resolve" if rs.no_resolve else ""
            rules.append(f"GEOIP,{rs.arg},{rs.group}{suffix}")
        elif rs.kind == "final":
            # Mihomo has no FINAL rule type (that is Clash Premium
            # spelling); its catch-all is MATCH. Emitting FINAL makes
            # mihomo fail the whole config ("format invalid").
            rules.append(f"MATCH,{rs.group}")
    if not any(r.startswith(("FINAL,", "MATCH,")) for r in rules):
        rules.append("MATCH,🚀 手动选择")
    return providers, rules


FALLBACK_BASE: dict = {
    "port": 7890, "socks-port": 7891, "allow-lan": False,
    "mode": "rule", "log-level": "info",
    "external-controller": "127.0.0.1:9090",
    "dns": {"enable": True, "nameserver": ["223.5.5.5", "8.8.8.8"]},
}


def _mark_base_fallback(client: httpx.AsyncClient, url: str) -> None:
    fallbacks = getattr(client, "_merge_base_fallbacks", None)
    if isinstance(fallbacks, set):
        fallbacks.add(url)
    else:
        try:
            client._merge_base_fallbacks = {url}
        except AttributeError:
            pass


async def fetch_base(client: httpx.AsyncClient, ini: IniData) -> dict:
    """The ini's clash_rule_base template. Without a base_url the
    minimal FALLBACK_BASE is used. If a base_url IS configured and
    cannot be fetched due to a transient upstream error, a fresh local
    cache snapshot (under <merge_cache_root>/rule-cache) is used when
    available; otherwise the run fails (FetchError "convert") instead
    of silently publishing a config built on FALLBACK_BASE."""
    if not ini.base_url:
        return dict(FALLBACK_BASE)
    from app.fetcher import (
        atomic_write_text,
        is_transient_error,
        read_body,
        record_cache_fallback,
        rule_cache_path,
        rule_cache_ttl_hours,
    )
    existing = getattr(client, "_merge_base_fallbacks", None)
    if isinstance(existing, set):
        existing.discard(ini.base_url)
    cache_path = rule_cache_path(client, "base", ini.base_url, ext="yaml")
    ttl = rule_cache_ttl_hours(client)
    try:
        _, body = await read_body(client, ini.base_url, timeout=30)
    except Exception as e:  # noqa: BLE001 - reported as a convert failure unless transient cache hit
        if is_transient_error(e) and cache_path is not None and ttl > 0 and cache_path.is_file():
            try:
                if (time.time() - cache_path.stat().st_mtime) <= ttl * 3600:
                    cached = yaml.safe_load(cache_path.read_text(encoding="utf-8"))
                    if isinstance(cached, dict):
                        _mark_base_fallback(client, ini.base_url)
                        record_cache_fallback(client, "clash_rule_base")
                        return cached
            except Exception:  # noqa: BLE001 - invalid/unreadable cache falls through
                pass
        if isinstance(e, FetchError):
            raise FetchError(
                "convert",
                f"clash_rule_base fetch failed: {e.reason}",
                kind=e.kind,
                http_status=e.http_status,
            ) from e
        raise FetchError("convert", f"clash_rule_base fetch failed: "
                         f"{type(e).__name__}: {e}"[:300]) from e
    try:
        raw_text = body.decode("utf-8-sig", errors="replace")
        base = yaml.safe_load(raw_text)
    except Exception as e:  # noqa: BLE001 - reported as a convert failure
        raise FetchError("convert", f"clash_rule_base fetch failed: "
                         f"{type(e).__name__}: {e}"[:300]) from e
    if not isinstance(base, dict):
        raise FetchError("convert", "clash_rule_base is not a YAML mapping")
    if cache_path is not None and ttl > 0:
        try:
            atomic_write_text(cache_path, raw_text)
        except OSError as exc:
            log.warning("converter: base cache write failed for %s: %s",
                        cache_path.name, type(exc).__name__)
    return base


def normalize_rule_types(doc: dict) -> dict:
    """Rewrite Clash Premium rule spellings to Mihomo spellings in
    ``doc["rules"]`` (GEO-SITE -> GEOSITE, GEO-IP -> GEOIP, FINAL ->
    MATCH). Covers rules from build_rules() and any rules copied from
    the base template when rule generation is off. Anything else is
    left untouched."""
    rules = doc.get("rules") or []
    fixed: list[str] = []
    for r in rules:
        if not isinstance(r, str):
            fixed.append(r)
            continue
        head, sep, rest = r.partition(",")
        upper = head.strip().upper()
        if upper == "GEO-SITE":
            fixed.append(f"GEOSITE,{rest}" if sep else "GEOSITE")
        elif upper == "GEO-IP":
            fixed.append(f"GEOIP,{rest}" if sep else "GEOIP")
        elif upper == "FINAL":
            fixed.append(f"MATCH,{rest}" if sep else "MATCH")
        else:
            fixed.append(r)
    doc["rules"] = fixed
    return doc


async def convert(proxies: list[dict], ini_text: str,
                  client: httpx.AsyncClient) -> tuple[dict, dict]:
    """Apply the ini to a proxy list; returns (clash_doc, stats)."""
    ini = parse_ini(ini_text)
    kept, excluded = apply_exclude([proxy for proxy in proxies if not is_racknerd(proxy)], ini)
    retained = {id(proxy) for proxy in kept}
    kept = [proxy for proxy in proxies if is_racknerd(proxy) or id(proxy) in retained]
    base_fallbacks = getattr(client, "_merge_base_fallbacks", None)
    if isinstance(base_fallbacks, set) and ini.base_url:
        base_fallbacks.discard(ini.base_url)
    base = await fetch_base(client, ini)
    base_cached_fallback = bool(
        ini.base_url and ini.base_url in getattr(client, "_merge_base_fallbacks", ())
    )
    doc = {k: v for k, v in base.items()
           if k not in ("proxies", "proxy-groups", "rules", "rule-providers",
                        "proxy-providers")}
    doc["proxies"] = kept
    doc["proxy-groups"] = build_proxy_groups(kept, ini)
    providers, rules = build_rules(ini)
    if providers:
        doc["rule-providers"] = providers
    if ini.enable_rule_generator or ini.overwrite_original_rules:
        doc["rules"] = rules
    normalize_rule_types(doc)
    stats = {"proxies_in": len(proxies), "excluded_by_ini": excluded,
             "proxies_out": len(kept), "groups": len(doc["proxy-groups"]),
             "rules": len(rules), "rule_providers": len(providers)}
    if base_cached_fallback:
        stats["base_cached_fallback"] = True
    return doc, stats


async def remote_convert(merged_yaml_text: str, ini_url: str,
                         subconverter_base: str,
                         merged_public_url: str,
                         client: httpx.AsyncClient) -> dict:
    """Opt-in remote subconverter call. Only usable when the merged
    intermediate file is publicly reachable (merged_public_url)."""
    if not merged_public_url:
        raise FetchError("convert", "use_remote_subconverter is on but "
                         "merged_public_url is empty — the remote service "
                         "cannot fetch a local file")
    url = (subconverter_base + "sub?target=clash"
           f"&url={quote(merged_public_url, safe='')}"
           f"&config={quote(ini_url, safe='')}")
    from app.fetcher import read_body
    try:
        status, body = await read_body(client, url, timeout=120, check_status=False)
    except httpx.HTTPError as e:
        raise FetchError("convert", f"subconverter request failed: "
                         f"{type(e).__name__}: {e}"[:300]) from e
    text = body.decode("utf-8", errors="replace")
    if status != 200:
        raise FetchError("convert",
                         f"subconverter HTTP {status}: "
                         f"{text[:200]}")
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise FetchError("convert", f"subconverter returned invalid YAML: "
                         f"{e}"[:300]) from e
    if not isinstance(doc, dict) or not doc.get("proxies"):
        raise FetchError("convert", "subconverter returned no proxies")
    # The remote service emits Clash Premium spellings (GEO-SITE /
    # GEO-IP); Mihomo rejects those, so normalize before returning.
    return normalize_rule_types(doc)
