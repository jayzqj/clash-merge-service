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
import itertools
import json
import logging
import math
import os
import re
import socket
import ssl
import tempfile
import threading
import time
from pathlib import Path

import httpx

from app.node_links import extract_node_source, is_node_source, parse_clash_nodes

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
_REVOKED_STATUSES = frozenset({401, 403, 404, 410})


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
    client.merge_cache_fallbacks = []
    client.merge_ua_fallbacks = set()
    client.merge_ssrf_check = False
    return client


def _ttl_hours(raw, default: float) -> float:
    if isinstance(raw, bool) or raw is None:
        return default
    try:
        value = float(raw)
    except (TypeError, ValueError, OverflowError):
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
    data = cfg.data if cfg is not None else {}
    client.merge_source_cache_ttl_hours = _ttl_hours(
        data.get("source_cache_ttl_hours"), DEFAULT_SOURCE_CACHE_TTL_HOURS
    )
    client.merge_rule_cache_ttl_hours = _ttl_hours(
        data.get("rule_cache_ttl_hours"), DEFAULT_RULE_CACHE_TTL_HOURS
    )
    return client


def response_limit(cfg=None) -> int:
    try:
        mb = int((cfg.data.get("fetch_max_mb") if cfg else None) or 0)
    except (TypeError, ValueError, OverflowError):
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
        if isinstance(cause, ssl.SSLError):
            return "security", None
        seen.add(id(cause))
        cause = cause.__cause__ or cause.__context__
    if isinstance(exc, FetchError):
        return exc.kind, exc.http_status
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        return ("transient" if _is_transient_status(status) else "http_status"), status
    if isinstance(exc, httpx.ConnectError) and "CERTIFICATE_VERIFY_FAILED" in str(exc).upper():
        return "security", None
    if isinstance(exc, (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError)):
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


def source_cache_ttl_hours(client: httpx.AsyncClient) -> float:
    return _ttl_hours(getattr(client, "merge_source_cache_ttl_hours", None), DEFAULT_SOURCE_CACHE_TTL_HOURS)


def rule_cache_ttl_hours(client: httpx.AsyncClient) -> float:
    return _ttl_hours(getattr(client, "merge_rule_cache_ttl_hours", None), DEFAULT_RULE_CACHE_TTL_HOURS)


def _source_cache_path(client: httpx.AsyncClient, url: str, sub_id: str | None = None) -> Path | None:
    root = getattr(client, "merge_cache_root", None)
    if not root:
        return None
    key = url_cache_hash(url)
    if sub_id:
        key = url_cache_hash(f"{sub_id}\0{url}")
    return Path(root) / "source-cache" / f"{key}.json"


def rule_cache_path(client: httpx.AsyncClient, cache_kind: str, url: str,
                    ext: str = "txt") -> Path | None:
    root = getattr(client, "merge_cache_root", None)
    if not root:
        return None
    safe_kind = _safe_cache_kind(cache_kind)
    return Path(root) / "rule-cache" / f"{safe_kind}-{url_cache_hash(url)}.{ext}"


def atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name != "nt":
        os.chmod(path.parent, 0o700)
    # A private staging directory also restricts inherited ACLs on Windows
    # (Python 3.13), even when the cache directory predates this change.
    with tempfile.TemporaryDirectory(dir=path.parent) as staging:
        tmp = Path(staging) / "snapshot"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
            stream.write(text.encode("utf-8"))
        os.replace(tmp, path)


# Compare logical downloads across clients, including all routes and UAs.
# A transient failure never advances the last definitive result.
_request_order = itertools.count()
_cache_lock = threading.Lock()
_last_result: dict[Path, int] = {}
_blocked_paths: set[Path] = set()


def _update_cache(path: Path | None, order: int, text: str | None) -> None:
    if path is None:
        return
    with _cache_lock:
        if order < _last_result.get(path, -1):
            return
        _last_result[path] = order
        try:
            if text is None:
                _blocked_paths.add(path)
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    atomic_write_text(path, "")
            else:
                atomic_write_text(path, text)
            _blocked_paths.discard(path)
        except Exception as exc:
            log.warning("cache update failed: %s", type(exc).__name__)


def _read_cache(path: Path, client: httpx.AsyncClient, ttl: float) -> str:
    if path in _blocked_paths:
        raise ValueError("revoked cache")
    limit = getattr(client, "merge_max_bytes", MAX_RESPONSE_BYTES)
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        if not 0 <= time.time() - info.st_mtime <= ttl * 3600 or info.st_size > limit:
            raise ValueError("invalid cache age or size")
        data = stream.read(info.st_size + 1)
        if len(data) != info.st_size:
            raise ValueError("cache size changed")
    return data.decode("utf-8")


def _save_source_cache(client, url, sub_id, nodes, response_bytes, order):
    try:
        path = _source_cache_path(client, url, sub_id)
        if path is None or source_cache_ttl_hours(client) <= 0:
            return
        payload = json.dumps({"saved_at": time.time(), "response_bytes": response_bytes,
                              "nodes": nodes}, ensure_ascii=False, allow_nan=False,
                             separators=(",", ":"))
        _update_cache(path, order, payload)
    except Exception as exc:
        log.warning("source cache write failed: %s", type(exc).__name__)


def _load_source_cache(client, url, sub_id, minimum):
    try:
        path = _source_cache_path(client, url, sub_id)
        ttl = source_cache_ttl_hours(client)
        if path is None or ttl <= 0:
            return None
        raw = json.loads(_read_cache(path, client, ttl))
        saved_at = raw["saved_at"]
        if type(saved_at) not in (int, float) or not 0 <= time.time() - saved_at <= ttl * 3600:
            return None
        size = raw.get("response_bytes", 0)
        if type(size) is not int or not 0 <= size <= getattr(client, "merge_max_bytes", MAX_RESPONSE_BYTES):
            return None
        nodes = raw["nodes"]
        if not isinstance(nodes, list) or not max(1, minimum) <= len(nodes) <= MAX_NODES_PER_SOURCE:
            return None
        if any(not isinstance(node, dict) or not node.get("name") for node in nodes):
            return None
        return parse_clash_nodes(json.dumps(nodes, allow_nan=False))
    except Exception:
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


def parse_subscription_body(content: bytes) -> list[dict]:
    """Use the same format extraction for downloaded and pasted nodes."""
    text = content.decode("utf-8-sig", errors="replace")
    if not text:
        raise FetchError("fetch", "empty response body", kind="parse")
    for marker in PLAIN_TEXT_ERROR_MARKERS:
        if marker in text[:500]:
            raise FetchError("fetch", "provider returned an error", kind="parse")
    try:
        return extract_node_source(text)[0]
    except Exception:
        raise FetchError("fetch", "无法解析有效节点", kind="parse") from None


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
        except Exception:
            raise FetchError("fetch", "无法解析有效节点", kind="parse") from None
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

    def parse(body: bytes):
        nodes = _check_min_nodes(_check_node_count(parse_subscription_body(body)), minimum)
        return nodes, len(body)

    order = next(_request_order)
    failure = None
    for ua in (PRIMARY_SUBSCRIPTION_UA, *FALLBACK_SUBSCRIPTION_UAS):
        try:
            nodes, size = await _fetch(url, client, timeout, parse, {"User-Agent": ua})
        except FetchError as exc:
            if exc.kind in ("security", "size_limit"):
                if failure is not None and failure.http_status in _REVOKED_STATUSES:
                    exc.http_status = failure.http_status
                failure = exc
                break
            if failure is None or exc.http_status in _REVOKED_STATUSES:
                failure = exc
            if not _should_try_ua_fallback(exc):
                break
        else:
            if ua != PRIMARY_SUBSCRIPTION_UA:
                client.merge_ua_fallbacks.add(url)
            _save_source_cache(client, url, sub_id, nodes, size, order)
            return nodes

    if failure.http_status in _REVOKED_STATUSES:
        _update_cache(_source_cache_path(client, url, sub_id), order, None)
    elif allow_cache_fallback and is_transient_error(failure):
        cached = _load_source_cache(client, url, sub_id, minimum)
        if cached is not None:
            if hasattr(client, "merge_routes"):
                client.merge_routes[url] = "cache-fallback"
            client.merge_cache_fallbacks.append(sub_id or url_cache_hash(url)[:8])
            return cached
    raise failure


def _combine_error_classification(first: Exception, second: Exception) -> tuple[str, int | None]:
    k1, s1 = _classify_error(first)
    k2, s2 = _classify_error(second)
    refusal = next((s for s in (s2, s1) if s in _REVOKED_STATUSES), None)
    if "security" in (k1, k2):
        return "security", refusal
    if "size_limit" in (k1, k2):
        return "size_limit", refusal
    if refusal is not None:
        return "http_status", refusal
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
                transient = is_transient_error(exc) and (
                    not isinstance(exc, httpx.HTTPStatusError) or exc.response.status_code in (502, 503, 504))
                if retry or not transient:
                    raise
                await asyncio.sleep(0.3)
        value = parse(body)
        if hasattr(client, "merge_routes"):
            client.merge_routes[url] = route
        return value
    try:
        return await attempt(client, getattr(client, "merge_route", "direct"))
    except (httpx.HTTPError, httpx.InvalidURL, FetchError) as first:
        first_kind, first_status = _classify_error(first)
        if first_kind in ("security", "size_limit"):
            if isinstance(first, FetchError):
                raise
            raise FetchError("fetch", "TLS 验证失败", kind="security") from None
        if getattr(client, "merge_direct_fallback", False):
            try:
                async with _client(timeout) as direct:
                    direct.merge_ssrf_check = True
                    return await attempt(direct, "direct-fallback")
            except (httpx.HTTPError, httpx.InvalidURL, FetchError) as second:
                kind, status = _combine_error_classification(first, second)
                raise FetchError(
                    "fetch",
                    f"代理和直连均失败：{_describe(first)} / {_describe(second)}",
                    kind=kind,
                    http_status=status,
                ) from None
        if isinstance(first, FetchError):
            raise
        raise FetchError(
            "fetch",
            f"{type(first).__name__}" + (f" HTTP {first_status}" if first_status else ""),
            kind=first_kind,
            http_status=first_status,
        ) from None


async def fetch_text(url: str, client: httpx.AsyncClient,
                     timeout: float = 30.0) -> str:
    return await _fetch(url, client, timeout, _decode_text)


def _decode_text(body: bytes) -> str:
    try:
        return body.decode("utf-8-sig")
    except UnicodeError:
        raise FetchError("fetch", "响应编码无效", kind="parse") from None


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
    is_base = safe_kind == "clash_rule_base"
    path = rule_cache_path(client, "base", url, "yaml") if is_base else rule_cache_path(client, safe_kind, url)
    order = next(_request_order)
    ttl = rule_cache_ttl_hours(client)

    def validate(text):
        try:
            if safe_kind == "ini":
                from app.converter import parse_ini, validate_remote_ini

                validate_remote_ini(text)
                if validator is parse_ini or validator is validate_remote_ini:
                    return text
            if not text.strip() or (validator is not None and validator(text) is False):
                raise ValueError
        except Exception:
            raise FetchError("fetch", "规则或模板内容无效", kind="parse") from None
        return text

    try:
        text = await _fetch(url, client, timeout, lambda body: validate(_decode_text(body)))
    except FetchError as exc:
        if exc.http_status in _REVOKED_STATUSES:
            _update_cache(path, order, None)
        elif allow_cache_fallback and is_transient_error(exc) and path is not None and ttl > 0:
            try:
                cached = validate(_read_cache(path, client, ttl))
            except Exception:
                pass
            else:
                if hasattr(client, "merge_routes"):
                    client.merge_routes[url] = "cache-fallback"
                client.merge_cache_fallbacks.append(safe_kind)
                return cached, True
        raise
    if ttl > 0:
        _update_cache(path, order, text)
    return text, False
