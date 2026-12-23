"""Fetch one Clash subscription and validate it is really a config.

Validation is deliberately stricter than "HTTP 200": a known failure
mode (2026-11-11) is a provider returning HTTP 400 with the plain-text
body ``Subscription source #10 could not be fetched or contains no
valid node info.`` — and in general any non-YAML / empty response must
not be treated as a subscription.

Per-source tolerance (user's decision 2026-11-13, after one source
returned HTTP 502 and another "No nodes were found!"): a failed
source is SKIPPED and the run continues with the remaining sources;
only when ALL sources fail does the run fail (and keep the last good
output file). The pipeline records each skipped source (URL + reason)
in the run report as ``sources_failed`` — shown on the admin page,
never in the WeChat notification.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import socket
import ssl
import time
from pathlib import Path

import httpx
import yaml
from app.node_links import is_node_source, extract_node_source, parse_clash_nodes

log = logging.getLogger(__name__)

# httpx must NOT read proxy settings from the environment implicitly:
# this dev VM's NO_PROXY contains bracketed IPv6 entries that httpx
# 0.28 fails to parse ("Invalid port: ':1]'"), which breaks every
# client construction. Take the proxy explicitly (if set) instead.
# SSL verification uses the *system* CA store, not certifi: the dev
# VM's egress proxy MITMs TLS with a CA that lives in /etc/ssl/certs
# (hatch-egress-ca.pem), so certifi-based verification fails here.
# The system store also verifies real public certs on the VPS.

# Redirects (review item 18): subscription short links ("/s/xxx") answer
# 301/302, and httpx does not follow redirects by default. Follow at most
# MAX_REDIRECTS hops, but never let a provider-controlled Location
# downgrade https to http or point the service at itself / the LAN
# (e.g. the local mihomo controller). Only literal addresses are
# checked; names are not resolved.
MAX_REDIRECTS = 5
_NUMERIC_LABEL = re.compile(r"(?:0x[0-9a-f]*|[0-9]+)")

# Response limits (security review S1): every download is streamed and
# aborted past the limit, so a hostile or broken provider cannot make the
# service read hundreds of MB into a 512 MiB cgroup. The limit applies to
# the decoded body (after gzip), which also bounds compression bombs.
# ``fetch_max_mb`` in config.json overrides the default.
MAX_RESPONSE_BYTES = 20 * 1024 * 1024
MAX_NODES_PER_SOURCE = 5000
# A subscription URL that yields fewer nodes than this is counted as a
# failed source (skipped and listed in ``sources_failed``). Not applied to
# node share links the admin entered directly. Default only:
# ``min_nodes_per_subscription`` in config.json (admin page) overrides it,
# 0 disables the check.
MIN_NODES_PER_SUBSCRIPTION = 5
_CHUNK = 64 * 1024

PRIMARY_SUBSCRIPTION_UA = "clash-verge/v2.5.10 (clash.meta; mihomo/1.19.15)"
FALLBACK_SUBSCRIPTION_UAS = ("v2rayN/7.10",)

DEFAULT_SOURCE_CACHE_TTL_HOURS = 48.0
DEFAULT_RULE_CACHE_TTL_HOURS = 168.0
_TRANSIENT_HTTP_STATUSES = frozenset({408, 429})
_UA_FALLBACK_HTTP_STATUSES = frozenset({400, 403})
_INVALID_SUBSCRIPTION_STATUSES = frozenset({401, 403, 404, 410})


def internal_host(host: str) -> bool:
    """localhost, or a literal IP that is not globally routable
    (loopback, private, link-local, CGNAT, unspecified, multicast...).
    Non-standard numeric forms such as ``2130706433`` or ``0x7f.1``
    resolve to IPs too, so they count as internal."""
    host = (host or "").strip().strip("[]").rstrip(".").lower()
    if not host or host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return all(_NUMERIC_LABEL.fullmatch(label) for label in host.split("."))
    return not address.is_global or address.is_multicast


def _internal_ip(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return True  # unparseable: refuse rather than guess
    return not address.is_global or address.is_multicast


async def ensure_external(url: httpx.URL) -> None:
    """SSRF guard for a DIRECT request (security review S5): reject a
    target whose host is internal as a literal, OR whose name resolves
    to any internal address (defeats rebinding tricks like
    ``127.0.0.1.nip.io``). Not callable when a proxy is in use: the
    proxy resolves the name, so the service never sees the IP — the
    caller skips this check on the proxied route and the comment on
    ``_fetch`` records why."""
    host = url.host
    if internal_host(host):
        raise FetchError("fetch", "拒绝请求：目标是本机或内网地址", kind="security")
    try:
        ipaddress.ip_address(host.strip("[]"))
        return  # already a literal, internal_host checked it
    except ValueError:
        pass
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, url.port or (443 if url.scheme == "https" else 80),
                                                             type=socket.SOCK_STREAM)
    except OSError:
        raise FetchError("fetch", "拒绝请求：无法解析目标域名", kind="security") from None
    for info in infos:
        if _internal_ip(info[4][0]):
            raise FetchError("fetch", "拒绝请求：目标域名解析到本机或内网地址", kind="security")


async def check_redirect(response: httpx.Response) -> None:
    """httpx response hook: runs before every redirect is followed.
    Error texts never include the URLs (they may carry tokens)."""
    if not response.has_redirect_location:
        return
    source = response.request.url
    try:
        target = source.join(response.headers["location"])
    except Exception:  # noqa: BLE001 - malformed Location header
        raise FetchError("fetch", "拒绝跳转：跳转地址无效", kind="security") from None
    if target.scheme not in ("http", "https"):
        raise FetchError("fetch", "拒绝跳转：跳转地址不是 http/https", kind="security")
    if source.scheme == "https" and target.scheme != "https":
        raise FetchError("fetch", "拒绝跳转：https 地址跳转到了 http 明文地址", kind="security")
    if internal_host(target.host) and not internal_host(source.host):
        raise FetchError("fetch", "拒绝跳转：跳转目标是本机或内网地址", kind="security")
    # Resolve the redirect target too (defeats names like 127.0.0.1.nip.io),
    # unless this request goes through a proxy (the proxy owns DNS and the
    # service never sees the IP) or the source itself is local (a local
    # source may redirect locally, same rule as the literal check above).
    # read_body stamps every direct-route request's extensions.
    if response.request.extensions.get("merge_ssrf_check") and not internal_host(source.host):
        await ensure_external(target)


def _client(timeout: float, proxy=None, transport=None) -> httpx.AsyncClient:
    client = httpx.AsyncClient(timeout=timeout, proxy=None if transport else proxy,
                               transport=transport, trust_env=False,
                               verify=ssl.create_default_context(),
                               follow_redirects=True, max_redirects=MAX_REDIRECTS,
                               event_hooks={"response": [check_redirect]})
    # SSRF DNS checks (S5) are OFF by default and turned on only by
    # make_client for a real, unproxied client. A proxied route can't be
    # checked (the proxy owns DNS); a mock transport in tests opens no
    # socket, so resolving the host would be pointless and fail.
    client.merge_ssrf_check = False
    return client


def _ttl_hours(cfg, key: str, default: float) -> float:
    if cfg is None:
        return default
    raw = cfg.data.get(key, default)
    if isinstance(raw, bool) or raw is None:
        return default
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(value):
        return default
    return max(0.0, value)


def make_client(timeout: float = 60.0, cfg=None) -> httpx.AsyncClient:
    proxy = (cfg.data.get("fetch_proxy_url") if cfg else None) or None
    if proxy is None:
        proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or None
    client = _client(timeout, proxy)
    client.merge_direct_fallback = bool(proxy and cfg and cfg.data.get("fetch_direct_fallback", True))
    client.merge_route = "proxy" if proxy else "direct"
    client.merge_routes = {}
    client.merge_max_bytes = response_limit(cfg)
    client.merge_min_nodes = min_nodes(cfg)
    client.merge_ssrf_check = proxy is None
    cfg_path = getattr(cfg, "path", None) if cfg is not None else None
    client.merge_cache_root = Path(cfg_path).parent / "data" if cfg_path else None
    client.merge_source_cache_ttl_hours = _ttl_hours(
        cfg, "source_cache_ttl_hours", DEFAULT_SOURCE_CACHE_TTL_HOURS
    )
    client.merge_rule_cache_ttl_hours = _ttl_hours(
        cfg, "rule_cache_ttl_hours", DEFAULT_RULE_CACHE_TTL_HOURS
    )
    client.merge_cache_fallbacks = []
    client.merge_ua_fallbacks = set()
    return client


def response_limit(cfg=None) -> int:
    try:
        mb = int((cfg.data.get("fetch_max_mb") if cfg else None) or 0)
    except (TypeError, ValueError):
        mb = 0
    return mb * 1024 * 1024 if mb > 0 else MAX_RESPONSE_BYTES


def min_nodes(cfg=None) -> int:
    value = cfg.data.get("min_nodes_per_subscription") if cfg else None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return MIN_NODES_PER_SUBSCRIPTION
    return value

PLAIN_TEXT_ERROR_MARKERS = (
    "could not be fetched",
    "contains no valid node info",
    "Subscription source",
)


class FetchError(Exception):
    def __init__(self, step: str, reason: str, *, kind: str = "", http_status: int | None = None):
        super().__init__(f"{step}: {reason}")
        self.step = step
        self.reason = reason
        self.kind = kind
        self.http_status = http_status


def _too_large(limit: int) -> FetchError:
    return FetchError("fetch", f"响应超过 {limit // (1024 * 1024)} MB 上限，已中断下载", kind="size_limit")


def _is_transient_status(status: int) -> bool:
    return status in _TRANSIENT_HTTP_STATUSES or 500 <= status <= 599


def _classify_error(exc: Exception) -> tuple[str, int | None]:
    cause = exc
    seen = set()
    while cause is not None and id(cause) not in seen:
        if isinstance(cause, ssl.SSLCertVerificationError):
            return "security", None
        seen.add(id(cause))
        cause = cause.__cause__ or cause.__context__
    if isinstance(exc, FetchError):
        return exc.kind, exc.http_status
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        return ("transient" if _is_transient_status(status) else "http_status"), status
    if isinstance(exc, httpx.TransportError):
        return "transient", None
    if isinstance(exc, httpx.TooManyRedirects):
        return "redirect", None
    return "http_error", None


def is_transient_error(exc: Exception) -> bool:
    """True only for upstream network/timeout or HTTP 408/429/5xx failures.
    Never True for SSRF/redirect blocks, response-size caps, or 400/401/403/404/410."""
    return _classify_error(exc)[0] == "transient"


def _should_try_ua_fallback(exc: Exception) -> bool:
    kind, status = _classify_error(exc)
    if kind == "http_status" and status in _UA_FALLBACK_HTTP_STATUSES:
        return True
    return kind in ("parse", "min_nodes")


def url_cache_hash(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def _safe_cache_kind(kind: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", (kind or "text").strip()).strip("_")
    return cleaned or "text"


def _client_ttl_hours(client: httpx.AsyncClient, attr: str, default: float) -> float:
    raw = getattr(client, attr, default)
    if isinstance(raw, bool) or raw is None:
        return default
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(value):
        return default
    return max(0.0, value)


def source_cache_ttl_hours(client: httpx.AsyncClient) -> float:
    return _client_ttl_hours(client, "merge_source_cache_ttl_hours", DEFAULT_SOURCE_CACHE_TTL_HOURS)


def rule_cache_ttl_hours(client: httpx.AsyncClient) -> float:
    return _client_ttl_hours(client, "merge_rule_cache_ttl_hours", DEFAULT_RULE_CACHE_TTL_HOURS)


def _source_cache_path(client: httpx.AsyncClient, url: str) -> Path | None:
    root = getattr(client, "merge_cache_root", None)
    if not root:
        return None
    return Path(root) / "source-cache" / f"{url_cache_hash(url)}.json"


def rule_cache_path(client: httpx.AsyncClient, cache_kind: str, url: str,
                    ext: str = "txt") -> Path | None:
    root = getattr(client, "merge_cache_root", None)
    if not root:
        return None
    safe_kind = _safe_cache_kind(cache_kind)
    return Path(root) / "rule-cache" / f"{safe_kind}-{url_cache_hash(url)}.{ext}"


def atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.parent / f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    try:
        tmp.write_text(text, encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def record_cache_fallback(client: httpx.AsyncClient, label: str) -> None:
    fallbacks = getattr(client, "merge_cache_fallbacks", None)
    if isinstance(fallbacks, list):
        fallbacks.append(label)
    elif fallbacks is None:
        try:
            client.merge_cache_fallbacks = [label]
        except AttributeError:
            pass


def _record_ua_fallback(client: httpx.AsyncClient, url: str) -> None:
    fallbacks = getattr(client, "merge_ua_fallbacks", None)
    if isinstance(fallbacks, set):
        fallbacks.add(url)
    elif fallbacks is None:
        try:
            client.merge_ua_fallbacks = {url}
        except AttributeError:
            pass


def _save_source_cache(client: httpx.AsyncClient, url: str, nodes: list[dict]) -> None:
    path = _source_cache_path(client, url)
    if path is None or source_cache_ttl_hours(client) <= 0:
        return
    try:
        payload = json.dumps({"saved_at": time.time(), "nodes": nodes}, ensure_ascii=False)
        atomic_write_text(path, payload)
    except (OSError, TypeError, ValueError) as exc:
        log.warning("source cache write failed for %s: %s", path.name, type(exc).__name__)


def _invalidate_source_cache(client: httpx.AsyncClient, url: str) -> None:
    path = _source_cache_path(client, url)
    if path is not None:
        try:
            path.unlink(missing_ok=True)
        except OSError as exc:
            log.warning("source cache invalidation failed for %s: %s", path.name, type(exc).__name__)


def _load_source_cache(client: httpx.AsyncClient, url: str, minimum: int) -> list[dict] | None:
    path = _source_cache_path(client, url)
    ttl = source_cache_ttl_hours(client)
    if path is None or ttl <= 0 or not path.is_file():
        return None
    try:
        limit = getattr(client, "merge_max_bytes", MAX_RESPONSE_BYTES)
        if path.stat().st_size > limit:
            return None
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError, RecursionError):
        return None
    if not isinstance(raw, dict):
        return None
    saved_at = raw.get("saved_at")
    if isinstance(saved_at, bool) or not isinstance(saved_at, (int, float)):
        return None
    now = time.time()
    if not now - ttl * 3600 <= saved_at <= now:
        return None
    nodes = raw.get("nodes")
    if not isinstance(nodes, list):
        return None
    if len(nodes) < minimum or len(nodes) > MAX_NODES_PER_SOURCE:
        return None
    try:
        return parse_clash_nodes(json.dumps(nodes))
    except (ValueError, TypeError, OverflowError, RecursionError):
        return None


async def read_body(client: httpx.AsyncClient, url: str, *, timeout: float,
                    headers=None, limit: int | None = None,
                    check_status: bool = True) -> tuple[int, bytes]:
    """GET ``url`` and return ``(status, body)``, reading at most ``limit``
    bytes. A declared Content-Length over the limit is refused before the
    body is read. With ``check_status`` an HTTP error status raises
    ``httpx.HTTPStatusError`` before the body is read."""
    if limit is None:
        limit = getattr(client, "merge_max_bytes", MAX_RESPONSE_BYTES)
    # SSRF guard (S5): stamp direct-route requests so check_redirect
    # resolves every provider-controlled redirect target. The FIRST URL is
    # NOT checked: it is admin-configured (subscription, ini, rule base),
    # and local sources such as a local subconverter are supported.
    # Skipped entirely when a proxy is in front (it owns DNS).
    extensions = {"merge_ssrf_check": True} if getattr(client, "merge_ssrf_check", False) else None
    async with client.stream("GET", url, timeout=timeout, headers=headers,
                             extensions=extensions) as resp:
        if check_status:
            resp.raise_for_status()
        declared = resp.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > limit:
            raise _too_large(limit)
        chunks: list[bytes] = []
        size = 0
        async for chunk in resp.aiter_bytes(_CHUNK):
            size += len(chunk)
            if size > limit:
                raise _too_large(limit)
            chunks.append(chunk)
        return resp.status_code, b"".join(chunks)


def _check_node_count(nodes: list[dict]) -> list[dict]:
    if len(nodes) > MAX_NODES_PER_SOURCE:
        raise FetchError("fetch", f"节点数 {len(nodes)} 超过单个订阅源上限 {MAX_NODES_PER_SOURCE}", kind="too_many_nodes")
    return nodes


def _check_min_nodes(nodes: list[dict], minimum: int = MIN_NODES_PER_SUBSCRIPTION) -> list[dict]:
    if len(nodes) < minimum:
        raise FetchError("fetch", f"节点数 {len(nodes)} 少于 {minimum} 个，记为失败", kind="min_nodes")
    return nodes


def _describe(exc: Exception) -> str:
    return exc.reason if isinstance(exc, FetchError) else type(exc).__name__


def _parse_proxies(text: str) -> list[dict]:
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise FetchError("fetch", "response is not a YAML mapping", kind="parse")
    proxies = data.get("proxies")
    if not isinstance(proxies, list) or not proxies:
        raise FetchError("fetch", "parsed YAML has no proxies (0 nodes)", kind="parse")
    good = []
    for p in proxies:
        if not isinstance(p, dict):
            continue
        if not p.get("name") or not p.get("server") or not p.get("port"):
            continue
        good.append(p)
    if not good:
        raise FetchError("fetch", "proxies present but none have name/server/port", kind="parse")
    return good


def parse_subscription_body(content: bytes) -> list[dict]:
    """Use the same format extraction for downloaded and pasted nodes."""
    text = content.decode("utf-8-sig", errors="replace")
    if not text:
        raise FetchError("fetch", "empty response body", kind="parse")
    for marker in PLAIN_TEXT_ERROR_MARKERS:
        if marker in text[:500]:
            raise FetchError("fetch", f"provider error text in body ({marker!r})", kind="parse")
    try:
        return extract_node_source(text)[0]
    except ValueError as exc:
        raise FetchError("fetch", str(exc), kind="parse") from None


async def fetch_subscription(
    url: str,
    client: httpx.AsyncClient,
    timeout: float = 60.0,
    *,
    sub_id: str | None = None,
    min_nodes_override: int | None = None,
    allow_cache_fallback: bool = False,
) -> list[dict]:
    if is_node_source(url):
        try:
            nodes = _check_node_count(extract_node_source(url)[0])
        except ValueError as exc:
            raise FetchError("fetch", str(exc), kind="parse") from None
        if hasattr(client, "merge_routes"):
            client.merge_routes[url] = "local"
        return nodes
    if (min_nodes_override is not None
            and not isinstance(min_nodes_override, bool)
            and isinstance(min_nodes_override, int)
            and min_nodes_override >= 0):
        minimum = min_nodes_override
    else:
        minimum = getattr(client, "merge_min_nodes", MIN_NODES_PER_SUBSCRIPTION)

    def parse(body: bytes) -> list[dict]:
        return _check_min_nodes(_check_node_count(parse_subscription_body(body)), minimum)

    try:
        nodes = await _fetch(url, client, timeout, parse, {"User-Agent": PRIMARY_SUBSCRIPTION_UA})
        _save_source_cache(client, url, nodes)
        return nodes
    except FetchError as first_exc:
        invalid = first_exc.http_status in _INVALID_SUBSCRIPTION_STATUSES
        if _should_try_ua_fallback(first_exc):
            for fallback_ua in FALLBACK_SUBSCRIPTION_UAS:
                try:
                    nodes = await _fetch(url, client, timeout, parse, {"User-Agent": fallback_ua})
                except FetchError as fb_exc:
                    if fb_exc.http_status in (401, 404, 410):
                        _invalidate_source_cache(client, url)
                        raise
                    if fb_exc.kind in ("security", "size_limit"):
                        raise
                    invalid |= fb_exc.http_status == 403
                    continue
                _record_ua_fallback(client, url)
                _save_source_cache(client, url, nodes)
                return nodes
        if invalid:
            _invalidate_source_cache(client, url)
            raise
        if allow_cache_fallback and is_transient_error(first_exc):
            cached = _load_source_cache(client, url, minimum)
            if cached is not None:
                if hasattr(client, "merge_routes"):
                    client.merge_routes[url] = "cache-fallback"
                record_cache_fallback(client, sub_id or url_cache_hash(url)[:8])
                return cached
        raise


def _combine_error_classification(first: Exception, second: Exception) -> tuple[str, int | None]:
    k1, s1 = _classify_error(first)
    k2, s2 = _classify_error(second)
    if "security" in (k1, k2):
        return "security", None
    if "size_limit" in (k1, k2):
        return "size_limit", None
    if k1 == "transient" and k2 == "transient":
        return "transient", s2 or s1
    if k1 == "transient":
        return k2, s2
    if k2 == "transient":
        return k1, s1
    return k2, s2


async def _fetch(url, client, timeout, parse, headers=None):
    limit = getattr(client, "merge_max_bytes", MAX_RESPONSE_BYTES)

    async def attempt(active, route):
        for retry in range(2):
            try:
                _, body = await read_body(active, url, timeout=timeout,
                                          headers=headers, limit=limit)
                break
            except httpx.HTTPError as exc:
                transient = (isinstance(exc, httpx.TransportError) and is_transient_error(exc)) or (
                    isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code in (502, 503, 504))
                if retry or not transient:
                    raise
                await asyncio.sleep(0.3)
        value = parse(body)
        if hasattr(client, "merge_routes"):
            client.merge_routes[url] = route
        return value
    try:
        return await attempt(client, getattr(client, "merge_route", "direct"))
    except (httpx.HTTPError, FetchError) as first:
        first_kind, first_status = _classify_error(first)
        if isinstance(first, FetchError) and first_kind in ("security", "size_limit"):
            raise first
        if first_kind != "security" and getattr(client, "merge_direct_fallback", False):
            try:
                async with _client(timeout) as direct:
                    # Inherit the SSRF-check setting from the primary
                    # client: the fallback is the same route kind (direct),
                    # and tests that inject a mock via the patched
                    # AsyncClient constructor have it disabled.
                    direct.merge_ssrf_check = getattr(client, "merge_ssrf_check", direct.merge_ssrf_check)
                    return await attempt(direct, "direct-fallback")
            except (httpx.HTTPError, FetchError) as second:
                kind, status = _combine_error_classification(first, second)
                raise FetchError(
                    "fetch",
                    f"代理和直连均失败：{_describe(first)} / {_describe(second)}",
                    kind=kind,
                    http_status=status,
                ) from second
        if isinstance(first, FetchError):
            raise
        raise FetchError(
            "fetch",
            f"{type(first).__name__}" + (f" HTTP {first_status}" if first_status else ""),
            kind=first_kind,
            http_status=first_status,
        ) from first


async def fetch_text(url: str, client: httpx.AsyncClient,
                     timeout: float = 30.0) -> str:
    return await _fetch(url, client, timeout, lambda body: body.decode("utf-8-sig"))


async def fetch_text_cached(
    url: str,
    client: httpx.AsyncClient,
    *,
    cache_kind: str = "text",
    timeout: float = 30.0,
    allow_cache_fallback: bool = False,
    validator=None,
) -> tuple[str, bool]:
    safe_kind = _safe_cache_kind(cache_kind)
    def validate(text: str) -> None:
        if safe_kind == "ini":
            from app.converter import parse_ini, validate_remote_ini

            validate_remote_ini(text)
            if validator is parse_ini:
                return
        if validator is not None:
            validator(text)

    path = rule_cache_path(client, safe_kind, url, ext="txt")
    ttl = rule_cache_ttl_hours(client)
    try:
        text = await fetch_text(url, client, timeout=timeout)
    except (FetchError, httpx.HTTPError) as exc:
        if allow_cache_fallback and is_transient_error(exc) and path is not None and ttl > 0 and path.is_file():
            try:
                age = time.time() - path.stat().st_mtime
                if age <= ttl * 3600:
                    cached = path.read_text(encoding="utf-8")
                    validate(cached)
                    record_cache_fallback(client, safe_kind)
                    return cached, True
            except Exception:  # noqa: BLE001 - invalid/unreadable cache falls through
                pass
        raise
    validate(text)
    if path is not None and ttl > 0:
        try:
            atomic_write_text(path, text)
        except OSError as exc:
            log.warning("rule cache write failed for %s: %s", path.name, type(exc).__name__)
    return text, False
