"""FastAPI app: admin UI + API.

Auth: production browser SSO or HTTP Basic. Username defaults to ``jayzqj`` (env ADMIN_USER);
password comes ONLY from env ADMIN_PASSWORD or a file named by
ADMIN_PASSWORD_FILE — never from the repo, never from config.json.
The API returns full subscription URLs (including tokens) to the
logged-in admin — the user asked for this on 2026-11-12; the page
is login-protected, so only the admin sees them. The webhook value
is still never echoed: see ``Config.public_view``.

The published YAML is served by THIS process at
``/subscription/<token>/jay_filtered.yaml`` on both Linux and Windows;
the token lives in ``subscription.token`` next to config.json. nginx
only reverse-proxies that path, it never serves the file statically.
The Windows launcher additionally enables local session authentication.
POST/DELETE /api/subscriptions use a separate persistent cookie credential;
the authenticated admin UI supplies it to the browser and API examples.
"""
from __future__ import annotations

import asyncio
import copy
import hmac
import logging
import os
import re
import secrets
import sqlite3
import time
from contextlib import asynccontextmanager, closing
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Literal

import httpx
import uvicorn
import yaml
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, PlainTextResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.config import Config, MAX_SKIP_KEYWORDS
from app.api_nodes import create_nodes_router
from app.fixed_exit import BACKUP_SITES, CN_SITES, IPV6_SITES, SITES, ExitHistory, ipinfo_token
from app.names import CC_TO_CN, SCORE_PREFIX, parse_score
from app.merge import dedup_key
from app.mihomo_yaml import dump_mihomo
from app.output_names import show_risk_score, subscription_document
from app.pipeline import ServiceState, load_state, persist_state, reschedule, run_pipeline, scheduler_loop
from app.fetcher import FetchError, fetch_subscription, make_client
from app.purity_diagnostics import issue_reasons, issue_summary
from app.purity_history import change_score_cache, published_scores, score_page
from app.schedule import CST, in_execution_window, now_cst
from app.score_cache import CacheConflict, METRICS, ScoreCache, normalized_ip, valid_score
from app import mcii, review, runtime
from app.mcii_manager import Manager, ReviewError
from app.node_links import import_source, import_sources, is_node_source, normalize_links, source_identity, MAX_SOURCE_LENGTH, PROTOCOLS

log = logging.getLogger(__name__)
security = HTTPBasic(auto_error=False)
ADMIN_USER = os.environ.get("ADMIN_USER", "jayzqj")
SUBSCRIPTION_API_COOKIE = "clash_merge_source_auth"
SCORE_INGEST_API_HEADER = "X-IPPure-Ingest-Token"
SSO_COOKIE = "__Host-clash-admin"
CHECKIN = "https://autocheckin.9527653.xyz"


def _shared_login() -> bool:
    return runtime.public_base() == "https://xiuyuan.9527653.xyz"


def _session(value: str, *, exchange=False, logout=False):
    if not _shared_login() or not re.fullmatch(r"[\w-]{43}", value, re.ASCII):
        raise HTTPException(401, "请重新登录")
    headers = {"X-Clash-Ticket" if exchange else "X-Clash-Session": value}
    if logout:
        headers["X-Clash-Logout"] = "1"
    try:
        response = httpx.post("http://127.0.0.1:8022/api/auth/clash/session",
                              headers=headers, timeout=4, trust_env=False)
        if response.status_code == 401:
            raise HTTPException(401, "请重新登录")
        response.raise_for_status()
        return response.json()
    except (httpx.HTTPError, ValueError):
        raise HTTPException(503, "登录服务暂时不可用，请稍后重试") from None

ADMIN_USER = os.environ.get("ADMIN_USER", "jayzqj")
_admin_password = os.environ.get("ADMIN_PASSWORD", "")
if not _admin_password and os.environ.get("ADMIN_PASSWORD_FILE"):
    try:
        _admin_password = Path(os.environ["ADMIN_PASSWORD_FILE"]).read_text(
            encoding="utf-8").strip()
    except OSError as e:
        log.warning("ADMIN_PASSWORD_FILE unreadable: %s", e)


def _check_auth(request: Request, credentials: HTTPBasicCredentials | None = Depends(security)) -> str:
    if credentials is None and _shared_login():
        return _session(request.cookies.get(SSO_COOKIE, ""))["username"]
    if not _admin_password:
        raise HTTPException(status_code=503,
                            detail="admin password not configured on server")
    if credentials is None:
        raise HTTPException(status_code=401, detail="unauthorized", headers={"WWW-Authenticate": "Basic"})
    ip = _client_ip(request)
    retry_after = _LOGIN_LIMITER.locked(ip)
    if retry_after:
        raise HTTPException(status_code=429, detail="too many failed logins, try again later",
                            headers={"Retry-After": str(retry_after)})
    user_ok = secrets.compare_digest(credentials.username, ADMIN_USER)
    pw_ok = secrets.compare_digest(credentials.password, _admin_password)
    if not (user_ok and pw_ok):
        if _LOGIN_LIMITER.fail(ip):
            log.warning("auth: failed admin login from %s; locked for %d s", ip, LOGIN_LOCK_SECONDS)
        else:
            log.warning("auth: failed admin login from %s", ip)
        raise HTTPException(
            status_code=401, detail="unauthorized",
            headers={"WWW-Authenticate": "Basic realm=\"clash-merge admin\""})
    _LOGIN_LIMITER.reset(ip)
    return credentials.username


# Login throttling (security review S2): the admin UI is on the public
# internet behind HTTP Basic, which browsers and scripts can retry without
# limit. After LOGIN_MAX_FAILURES consecutive wrong passwords from one IP,
# that IP gets 429 for LOGIN_LOCK_SECONDS, even with the right password.
# State is in memory only: a restart clears it, which is acceptable.
LOGIN_MAX_FAILURES = 5
LOGIN_LOCK_SECONDS = 15 * 60
_LOGIN_TRACKED_MAX = 10000


class LoginLimiter:
    def __init__(self, max_failures=LOGIN_MAX_FAILURES, lock_seconds=LOGIN_LOCK_SECONDS,
                 clock=time.monotonic):
        self.max_failures = max_failures
        self.lock_seconds = lock_seconds
        self.clock = clock
        # ip -> [consecutive failures, locked until (0 = not locked), last seen]
        self._entries: dict[str, list] = {}

    def locked(self, ip: str) -> int:
        """Seconds left on the lock, 0 when not locked."""
        entry = self._entries.get(ip)
        if not entry or not entry[1]:
            return 0
        left = entry[1] - self.clock()
        if left <= 0:
            del self._entries[ip]
            return 0
        return max(1, int(left + 0.999))

    def fail(self, ip: str) -> bool:
        """Record a failure; True when this failure starts a lock."""
        now = self.clock()
        if ip not in self._entries and len(self._entries) >= _LOGIN_TRACKED_MAX:
            self._prune(now)
        entry = self._entries.setdefault(ip, [0, 0.0, now])
        entry[0] += 1
        entry[2] = now
        if entry[0] >= self.max_failures:
            entry[0] = 0
            entry[1] = now + self.lock_seconds
            return True
        return False

    def reset(self, ip: str) -> None:
        self._entries.pop(ip, None)

    def _prune(self, now: float) -> None:
        stale = [ip for ip, (_, until, seen) in self._entries.items()
                 if (until and until <= now) or (not until and now - seen > self.lock_seconds)]
        for ip in stale:
            del self._entries[ip]
        if len(self._entries) >= _LOGIN_TRACKED_MAX:
            # Still full of live entries: drop the oldest unlocked ones.
            for ip, _ in sorted(((ip, e[2]) for ip, e in self._entries.items() if not e[1]),
                                key=lambda item: item[1])[:len(self._entries) // 2 or 1]:
                del self._entries[ip]


_LOGIN_LIMITER = LoginLimiter()


def _client_ip(request: Request) -> str:
    """The service listens on 127.0.0.1 only, behind nginx, which sets
    X-Real-IP. The header is trusted only from a loopback peer."""
    peer = request.client.host if request.client else ""
    if peer in ("127.0.0.1", "::1", "localhost", "testclient"):
        forwarded = request.headers.get("x-real-ip", "").strip()
        if forwarded:
            return forwarded[:64]
    return peer or "unknown"


CFG: Config | None = None
STATE: ServiceState | None = None
# Strong references to background tasks: asyncio only keeps weak
# references, so a fire-and-forget create_task() result can be
# garbage-collected mid-run.
_TASKS: set[asyncio.Task] = set()
# /api/ini cache: (ini_url, fetched_at, ini_text). The admin page
# polls; hitting gist on every poll is pointless and rate-limited.
_INI_CACHE_TTL = 300
_ini_cache: tuple[str, float, str] | None = None
_MUTATING = {"POST", "PUT", "PATCH", "DELETE"}


def _spawn(coro) -> asyncio.Task:
    task = asyncio.create_task(coro)
    _TASKS.add(task)
    task.add_done_callback(_TASKS.discard)
    return task


def _start_run(*, manual: bool) -> bool:
    """Start a full round in the background unless one is already
    running. Returns whether a round was actually started."""
    state = _state()
    if state.running or state.lock.locked():
        return False
    _spawn(run_pipeline(_cfg(), state, manual=manual))
    return True


@asynccontextmanager
async def lifespan(app: FastAPI):
    global CFG, STATE
    CFG = Config.load()
    runtime.ensure_subscription_api_token(CFG.path.parent)
    runtime.ensure_score_ingest_api_token(CFG.path.parent)
    os.environ["CLASH_MERGE_SUB_TOKEN"] = runtime.ensure_subscription_token(CFG.path.parent)
    for error in CFG.output_path_errors():
        log.error("config: %s — rounds will fail until config.json is fixed", error)
    if not runtime.public_base():
        log.warning("CLASH_MERGE_PUBLIC_BASE is unset or not an https origin; "
                    "the admin page and notifications cannot show the subscription URL")
    STATE = load_state(CFG)
    task = _spawn(scheduler_loop(CFG, STATE))
    _spawn(mcii.refresh_loop(CFG))
    app.state.mcii = Manager(CFG, MAX_SUBSCRIPTIONS)
    _spawn(app.state.mcii.loop())
    log.info("clash-merge service started; next run %s", STATE.next_run)
    yield
    pending = list(_TASKS)
    for pending_task in pending:
        pending_task.cancel()
    await asyncio.gather(*pending, return_exceptions=True)


# Security review S4: the interactive API docs (/docs, /redoc) and the
# OpenAPI schema (/openapi.json) are unauthenticated. nginx does not
# proxy them, so they are unreachable from the public site, but they are
# open to anyone who can reach the service directly (localhost, desktop).
# Nothing in this app consumes them, so turn them off entirely.
app = FastAPI(title="clash-merge-service", lifespan=lifespan,
              docs_url=None, redoc_url=None, openapi_url=None)


def _validation_message(err: dict) -> str:
    """One readable line per pydantic error, e.g. ``ini_url：长度不能超过 2048 个字符``."""
    loc = [str(p) for p in err.get("loc", ()) if p not in ("body", "query", "path")]
    field = ".".join(loc) or "请求"
    kind = err.get("type", "")
    ctx = err.get("ctx") or {}
    if kind == "string_too_long":
        text = f"长度不能超过 {ctx.get('max_length')} 个字符"
    elif kind == "string_too_short":
        text = f"长度不能少于 {ctx.get('min_length')} 个字符"
    elif kind == "too_long":
        text = f"最多 {ctx.get('max_length')} 项"
    elif kind == "missing":
        text = "缺少此字段"
    else:
        text = str(err.get("msg", "格式不正确"))
    return f"{field}：{text}"


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    """Request-body validation failures (field types, S7 length/count
    bounds) answer 400 ``{"errors": [...]}`` — the same shape as
    ``Config.validate`` failures — so the admin page shows a readable
    message instead of FastAPI's raw 422 detail list. Input values are
    never echoed back (they may be URLs with tokens)."""
    return JSONResponse(status_code=400,
                        content={"errors": [_validation_message(e) for e in exc.errors()]})


@app.middleware("http")
async def csrf_guard(request: Request, call_next):
    """CSRF guard for the Basic-auth API: browsers re-send Basic
    credentials automatically, so a cross-site form could otherwise
    POST to /api/*. Mutating API calls must carry the
    ``X-Requested-With`` header, which a cross-site page cannot set
    without a CORS preflight (and this app allows no CORS)."""
    if request.method == "POST" and request.url.path == "/api/sso":
        if not _shared_login() or request.headers.get("origin") != CHECKIN:
            return JSONResponse(status_code=403, content={"detail": "untrusted origin"})
        response = await call_next(request)
        response.headers["Access-Control-Allow-Origin"] = CHECKIN
        response.headers["Access-Control-Allow-Credentials"] = "true"
        return response
    if (request.method in _MUTATING and request.url.path.startswith("/api/")
            and request.headers.get("x-requested-with") != "XMLHttpRequest"):
        return JSONResponse(status_code=403,
                            content={"detail": "missing X-Requested-With header"})
    return await call_next(request)


# Security response headers (security review S3). CSP: the admin page
# serves exactly one inline <script> (signed per-request with a nonce,
# so 'unsafe-inline' script is NOT allowed) and inline styles.
# Everything else is denied; the
# page loads no external script, font or image, and talks only to its
# own origin. frame-ancestors/X-Frame-Options stop click-jacking.
def _csp() -> str:
    return ("default-src 'none'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Content-Security-Policy", _csp())
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


def _cfg() -> Config:
    assert CFG is not None
    return CFG


def _state() -> ServiceState:
    assert STATE is not None
    return STATE


def _subscription_api_token() -> str:
    try:
        return runtime.ensure_subscription_api_token(_cfg().path.parent)
    except (OSError, RuntimeError):
        raise HTTPException(status_code=503, detail="订阅源接口 Cookie 凭据不可用") from None


def _check_subscription_api_auth(request: Request) -> str:
    if _shared_login() and SSO_COOKIE in request.cookies:
        return _session(request.cookies[SSO_COOKIE])["username"]
    token = request.cookies.get(SUBSCRIPTION_API_COOKIE, "")
    if not runtime.valid_token(token) or not secrets.compare_digest(token, _subscription_api_token()):
        raise HTTPException(status_code=401, detail="缺少或无效的订阅源接口 Cookie")
    return "subscription-api"


def _score_ingest_api_token() -> str:
    try:
        return runtime.ensure_score_ingest_api_token(_cfg().path.parent)
    except (OSError, RuntimeError):
        raise HTTPException(status_code=503, detail="评分录入 API 凭据不可用") from None


def _check_score_ingest_api_auth(request: Request) -> str:
    supplied = request.headers.get(SCORE_INGEST_API_HEADER, "")
    expected = _score_ingest_api_token()
    if not runtime.valid_token(supplied) or not secrets.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="缺少或无效的评分录入 Token")
    return "ippure-ingest-api"


def _set_subscription_api_cookie(response, request: Request, token: str) -> None:
    response.headers["Cache-Control"] = "no-store"
    if _shared_login() and SSO_COOKIE in request.cookies:
        return
    response.set_cookie(SUBSCRIPTION_API_COOKIE, token, path="/api/subscriptions",
                        httponly=True, samesite="strict",
                        secure=request.url.scheme == "https" or bool(runtime.public_base()))


@app.get("/health")
async def health():
    return {"ok": True, "running": _state().running}


@app.post("/api/sso")
async def exchange_session(request: Request):
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 43:
            raise HTTPException(400, "无效登录票据")
        body.extend(chunk)
    ticket = body.decode("ascii", errors="replace")
    result = await asyncio.to_thread(_session, ticket, exchange=True)
    response = Response(status_code=204)
    response.set_cookie(SSO_COOKIE, result["session"], max_age=604800, secure=True,
                        httponly=True, samesite="lax")
    response.delete_cookie(SUBSCRIPTION_API_COOKIE, path="/api/subscriptions")
    return response


@app.post("/api/logout")
def logout(request: Request):
    result = _session(request.cookies.get(SSO_COOKIE, ""), logout=True)
    response = JSONResponse({"logout": result["logout"]})
    response.delete_cookie(SSO_COOKIE, secure=True, httponly=True)
    response.delete_cookie(SUBSCRIPTION_API_COOKIE, path="/api/subscriptions")
    return response


_ADMIN_DIR = Path(__file__).parent / "static" / "admin"
_ADMIN_INDEX = _ADMIN_DIR / "index.html"
_ADMIN_ASSETS = _ADMIN_DIR / "assets"


@app.get("/admin")
@app.get("/admin/")
def admin_page(request: Request, credentials: HTTPBasicCredentials | None = Depends(security)):
    try:
        _check_auth(request, credentials)
    except HTTPException as error:
        if not _shared_login() or credentials or error.status_code != 401:
            raise
        return RedirectResponse(CHECKIN + "/login?site=clash", status_code=303,
                                headers={"Cache-Control": "no-store"})
    if not _ADMIN_INDEX.is_file():
        raise HTTPException(status_code=503, detail="管理前端尚未构建（缺少 app/static/admin/index.html）")
    response = HTMLResponse(_ADMIN_INDEX.read_text(encoding="utf-8"),
                            headers={"Cache-Control": "no-store"})
    _set_subscription_api_cookie(response, request, _subscription_api_token())
    return response


@app.get("/admin/assets/{asset_path:path}")
def admin_asset(asset_path: str, _user: str = Depends(_check_auth)):
    if not asset_path or "\\" in asset_path or "\x00" in asset_path:
        raise HTTPException(status_code=404, detail="not found")
    base = _ADMIN_ASSETS.resolve()
    target = (base / asset_path).resolve()
    try:
        target.relative_to(base)
    except ValueError:
        raise HTTPException(status_code=404, detail="not found") from None
    if not target.is_file():
        raise HTTPException(status_code=404, detail="not found")
    return FileResponse(target, headers={"Cache-Control": "private, max-age=31536000, immutable"})


@app.get("/api/status")
async def api_status(summary: bool = False, _user: str = Depends(_check_auth)):
    status = _state().status()
    if summary and status.get("last_run"):
        last = status["last_run"]
        compact = {key: value for key, value in last.items() if not isinstance(value, (list, dict))}
        compact["excluded_protocols"] = last.get("excluded_protocols", [])
        if 'rejections' in last:
            compact['rejection_counts'] = {reason: len(names) for reason, names in last['rejections'].items()}
        if "included_countries" in last:
            compact["included_countries"] = last["included_countries"]
        if "connectivity_direct_successes" in last:
            compact["connectivity_direct_successes"] = last["connectivity_direct_successes"]
        for key in ("step_timings", "check_timings", "exit_site_stats"):
            if key in last:
                compact[key] = last[key]
        compact["source_routes"] = last.get("source_routes", [])[:30]
        compact["sources_failed_count"] = len(last.get("sources_failed", []))
        compact["sources_failed"] = [{"source": item.get("name") or item.get("id") or "订阅源",
            "error": str(item.get("error", ""))[:250]} for item in last.get("sources_failed", [])[:10]]
        compact["tested_chains_count"] = len(last.get("tested_chains", []))
        compact["front_candidates_count"] = len(last.get("front_candidates", []))
        if last.get("exit_errors"):
            compact["exit_error_groups"] = issue_summary(last["exit_errors"])
            compact["exit_error_nodes"] = len(last["exit_errors"])
        issues = last.get("purity_errors")
        if issues is not None and last.get("purity_enabled", True):
            compact["purity_error_nodes"] = len(issues)
            compact["purity_error_groups"] = issue_summary(issues)
        status["last_run"] = compact
    return status


@app.get("/api/purity-errors")
async def api_purity_errors(started_at: str, reason: str, page: int = 1, metric: str = "purity",
                            _user: str = Depends(_check_auth)):
    last = _state().last_run or {}
    if last.get("started_at") != started_at:
        raise HTTPException(status_code=409, detail="执行报告已更新，请刷新后查看")
    if page < 1:
        raise HTTPException(status_code=400, detail="页码须大于零")
    if metric not in ("purity", "cf", "ig", "exit"):
        raise HTTPException(status_code=400, detail="未知检测类型")
    matches = [item for item in last.get(metric + "_errors", []) if reason in issue_reasons(item)]
    offset = (page - 1) * 20
    return {"items": matches[offset:offset + 20], "total": len(matches), "page_size": 20}


@app.get("/api/config")
async def api_get_config(request: Request, summary: bool = False, _user: str = Depends(_check_auth)):
    view = _cfg().public_view()
    if summary:
        manager = getattr(app.state, 'mcii', None)
        accounts = {account['local']: account for account in manager.accounts.values()
                    if account.get('local')} if manager and manager.cfg is _cfg() else {}
        for source in view.get('subscriptions', []):
            value = source.get('url', '')
            account = accounts.get(source['id']) if mcii.fingerprint(value) else None
            updated = account.get('updated') if account else None
            count = _state().source_count(source, updated or '')
            if account:
                manager.name_source(account, source)
                source['managed_name'] = bool(account.get('email'))
                if updated:
                    source.setdefault('updated_at', updated)
                    if count is None and not account.get('paused'):
                        count = next((item['count'] for item in account['items']
                                      if item['id'] == account.get('remote')), None)
            if count is not None:
                source['node_count'] = count
            source['source_kind'] = 'nodes' if is_node_source(value) else 'subscription'
            source['url'] = value[:160] + ('…' if len(value) > 160 else '')
    view["available_countries"] = CC_TO_CN
    view["ipinfo_configured"] = bool(ipinfo_token())
    view['exit_sites'] = {'IPv4 主站': SITES, '中国大陆补测': CN_SITES,
                          'IPv4 备用站': BACKUP_SITES, 'IPv6 站点': IPV6_SITES}
    view["available_protocols"] = sorted(set(((_state().last_run or {}).get("protocols_seen", [])))
        | set(view.get("excluded_protocols", []))
        | PROTOCOLS)
    view["subscription_url"] = runtime.subscription_url()
    view["v2rayn_subscription_url"] = runtime.subscription_url("v2rayn")
    token = _subscription_api_token()
    view["subscription_api_auth"] = {"cookie_name": SUBSCRIPTION_API_COOKIE, "cookie_value": token}
    view["score_ingest_api_auth"] = {
        "header_name": SCORE_INGEST_API_HEADER,
        "token": _score_ingest_api_token(),
    }
    response = JSONResponse(view)
    _set_subscription_api_cookie(response, request, token)
    return response


def _subscription_output(token: str) -> Path:
    expected = os.environ.get("CLASH_MERGE_SUB_TOKEN", "")
    if (not runtime.valid_token(expected)
            or not secrets.compare_digest(token.encode("utf-8"), expected.encode("utf-8"))):
        raise HTTPException(status_code=404, detail="not found")
    cfg = _cfg()
    if cfg.output_path_errors():
        raise HTTPException(status_code=404, detail="not found")
    output = Path(cfg.output_path)
    if not output.is_file():
        raise HTTPException(status_code=404, detail="尚未生成订阅，请添加订阅源并完成一轮检测")
    return output


class ReviewSelection(BaseModel):
    snapshot: str = Field(pattern=r'^[0-9a-f]{32}$')
    ids: list[int] = Field(min_length=1, max_length=100000)


def _review_rows(snapshot):
    if not snapshot or (_state().last_run or {}).get('review_id') != snapshot:
        raise HTTPException(409, '报告已更新，请刷新后重新选择')
    try:
        return review.load(_cfg(), snapshot)
    except (OSError, ValueError):
        raise HTTPException(409, '节点明细不可用，请刷新或等待下一轮检测') from None


@app.get('/api/node-review')
def review_nodes(snapshot: str, _user: str = Depends(_check_auth)):
    return {'rows': list(review.describe(_review_rows(snapshot)))}


@app.post('/api/node-review')
def create_review(body: ReviewSelection, _user: str = Depends(_check_auth)):
    base = runtime.public_base()
    try:
        token, count = review.create(_cfg(), _review_rows(body.snapshot), body.ids)
    except ValueError as error:
        raise HTTPException(400, str(error)) from None
    return {'url': f'{base}/subscription/{token}/review.yaml', 'count': count,
            'id': review.link_id(token), 'expires': int(time.time()) + review.LIFETIME}


@app.delete('/api/node-review/{link_id}')
def revoke_review(link_id: str, _user: str = Depends(_check_auth)):
    if not re.fullmatch('[0-9a-f]{64}', link_id):
        raise HTTPException(404, 'not found')
    (review.directory(_cfg()) / (link_id + '.yaml')).unlink(missing_ok=True)
    return {'ok': True}


@app.get('/subscription/{token}/review.yaml')
def download_review(token: str):
    content = review.download(_cfg(), token)
    if content is None:
        raise HTTPException(404, 'not found')
    return Response(content, media_type='application/yaml', headers={'Cache-Control': 'no-store'})


@lru_cache(maxsize=1)
def _subscription_yaml(raw: bytes, show_score: bool) -> bytes:
    doc = yaml.load(raw, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    if not isinstance(doc, dict) or not isinstance(doc.get("proxies"), list):
        raise ValueError("invalid published document")
    if not doc["proxies"]:
        return raw
    return dump_mihomo(subscription_document(doc, show_score), width=100000).encode("utf-8")


def _published_scores_need_refresh(raw: bytes, cfg: Config) -> bool:
    if not show_risk_score(cfg):
        return False
    try:
        document = yaml.load(raw, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    except yaml.YAMLError:
        return False
    if not isinstance(document, dict) or not isinstance(document.get("proxies"), list):
        return False
    proxies = document["proxies"]
    records = published_scores(cfg, proxies)
    for proxy in proxies:
        if not isinstance(proxy, dict):
            continue
        name = str(proxy.get("name", ""))
        prefix = SCORE_PREFIX.match(name)
        record = records.get(dedup_key(proxy), {})
        score = record.get("score")
        is_ipquery = record.get("score_source") == "ipquery_fallback"
        if type(score) is int:
            if parse_score(name) != score or bool(prefix and prefix.group("ipquery")) != is_ipquery:
                return True
        elif prefix and not prefix.group("ipquery"):
            return True
    return False


async def _latest_client_subscription(token: str) -> bytes:
    output = _subscription_output(token)
    try:
        raw = output.read_bytes()
        if _published_scores_need_refresh(raw, _cfg()):
            state = _state()
            if state.running:
                raise HTTPException(
                    status_code=503,
                    detail="完整检测正在生成最新评分订阅，请等待检测结束后重试",
                    headers={"Cache-Control": "no-store"},
                )
            from app.pipeline import reapply_rules
            report = await reapply_rules(_cfg(), state)
            if not report.get("ok"):
                raise HTTPException(
                    status_code=503,
                    detail="评分缓存已更新但订阅重新生成失败，请稍后重试",
                    headers={"Cache-Control": "no-store"},
                )
        return _subscription_yaml(output.read_bytes(), show_risk_score(_cfg()))
    except HTTPException:
        raise
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, yaml.YAMLError):
        raise HTTPException(status_code=503, detail="无法读取或更新评分订阅",
                            headers={"Cache-Control": "no-store"}) from None


@app.get("/subscription/{token}/jay_filtered.yaml")
async def subscription(token: str):
    return Response(await _latest_client_subscription(token), media_type="application/yaml",
                    headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                             "X-Content-Type-Options": "nosniff"})


@app.get("/subscription/{token}/jay_filtered.txt")
async def v2rayn_subscription(token: str):
    from app.v2rayn import export_subscription

    try:
        doc = yaml.load(await _latest_client_subscription(token), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
        content, count, skipped = export_subscription(doc)
    except (OSError, ValueError, yaml.YAMLError):
        raise HTTPException(status_code=503, detail="无法读取已发布订阅", headers={"Cache-Control": "no-store"}) from None
    if not count and skipped:
        raise HTTPException(status_code=422, detail="已发布节点均无法转换为 v2rayN 分享链接（协议、参数或前置链路不兼容）",
                            headers={"Cache-Control": "no-store"})
    return PlainTextResponse(content, headers={"Cache-Control": "no-store",
                             "X-Subscription-Nodes": str(count),
                             "X-Subscription-Skipped": str(sum(skipped.values()))})


# Field bounds (security review S7): the admin is trusted, so these are
# guard rails against a fat-finger or a runaway config file, not an
# attacker. URLs and names are length-capped; lists and the subscription
# total are count-capped (see MAX_SUBSCRIPTIONS in the add handler).
_MAX_URL = 2048
_MAX_PROTOCOLS = 64
# A real deployment has a handful of subscription sources; this only
# stops the config file from growing without bound.
MAX_SUBSCRIPTIONS = 200


class SettingsIn(BaseModel):
    run_now: bool = Field(default=True, strict=True)
    interval_seconds: int | None = None
    full_scan_interval_seconds: int | None = Field(default=None, strict=True)
    execution_start: str | None = None
    execution_end: str | None = None
    notify_enabled: bool | None = None
    wechat_webhook: str | None = Field(default=None, max_length=_MAX_URL)  # empty/absent = keep current
    ini_url: str | None = Field(default=None, max_length=_MAX_URL)
    subconverter_base: str | None = Field(default=None, max_length=_MAX_URL)
    output_path: str | None = None  # read-only: accepted only when unchanged
    purity_enabled: bool | None = None
    purity_filter_enabled: bool | None = None
    purity_threshold: float | None = Field(default=None, ge=0, le=100, strict=True)
    purity_workers: int | None = None
    purity_delay_screen: bool | None = None
    purity_attr_mode: Literal["shadow", "dual_track", "exit_only"] | None = None
    attribute_ttl_hours: int | None = Field(default=None, ge=1, le=720, strict=True)
    attribute_filter_enabled: bool | None = Field(default=None, strict=True)
    attribute_require_residential: bool | None = Field(default=None, strict=True)
    attribute_forbid_broadcast: bool | None = Field(default=None, strict=True)
    attribute_group_enabled: bool | None = Field(default=None, strict=True)
    decision_retention_runs: int | None = Field(default=None, ge=5, le=200, strict=True)
    backend_keywords: list[str] | None = Field(default=None, max_length=MAX_SKIP_KEYWORDS)
    dynamic_exit_ttl_days: int | None = Field(default=None, ge=0, le=365, strict=True)
    source_cache_ttl_hours: int | None = Field(default=None, ge=0, le=720, strict=True)
    rule_cache_ttl_hours: int | None = Field(default=None, ge=0, le=720, strict=True)
    exit_dedup_mode: Literal["exit_protocol", "entry_subnet"] | None = None
    exit_dedup_max_per_exit: int | None = Field(default=None, ge=1, le=10, strict=True)
    purity_keep_unscored_on_rate_limit: bool | None = Field(default=None, strict=True)
    check_dns_enabled: bool | None = Field(default=None, strict=True)
    shuffle_test_order: bool | None = Field(default=None, strict=True)
    check_front_enabled: bool | None = None
    front_scope: Literal["all", "country", "keyword"] | None = None
    front_countries: list[str] | None = Field(default=None, max_length=len(CC_TO_CN))
    front_keywords: list[str] | None = Field(default=None, max_length=MAX_SKIP_KEYWORDS)
    use_remote_subconverter: bool | None = None
    merged_public_url: str | None = Field(default=None, max_length=_MAX_URL)
    fetch_proxy_url: str | None = Field(default=None, max_length=_MAX_URL)
    fetch_direct_fallback: bool | None = None
    min_nodes_per_subscription: int | None = Field(default=None, ge=0, le=5000, strict=True)
    connectivity_enabled: bool | None = Field(default=None, strict=True)
    exit_policy: Literal['fixed', 'subnet', 'any'] | None = None
    exit_verification: Literal['strict', 'relaxed', 'optional'] | None = None
    exit_dedup_enabled: bool | None = Field(default=None, strict=True)
    connectivity_url: str | None = Field(default=None, max_length=_MAX_URL)
    connectivity_timeout_ms: int | None = None
    connectivity_rounds: int | None = Field(default=None, strict=True)
    connectivity_batch_size: int | None = Field(default=None, strict=True)
    included_countries: list[str] | None = Field(default=None, max_length=len(CC_TO_CN))
    excluded_protocols: list[str] | None = Field(default=None, max_length=_MAX_PROTOCOLS)
    connectivity_skip_keywords: list[str] | None = Field(default=None, max_length=MAX_SKIP_KEYWORDS)
    check_front: dict | None = None


class ScoreCacheClear(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope: Literal["all", "ip"]
    ip: str | None = Field(default=None, max_length=64)


class SubscriptionPatch(BaseModel):
    min_nodes: int | None = Field(default=None, ge=0, le=5000, strict=True)
    backend: bool | None = Field(default=None, strict=True)
    mcii_cookie: str = Field(default='', max_length=16384, repr=False)
    mcii_clear: bool = False
    mcii_confirm: str = ''
    enabled: bool | None = None
    url: str | None = Field(default=None, min_length=1, max_length=MAX_SOURCE_LENGTH)
    name: str | None = Field(default=None, max_length=100)

    @field_validator('url')
    @classmethod
    def check_source_length(cls, value):
        if value is not None:
            normalized = normalize_links(value)
            if not normalized:
                raise ValueError('请输入订阅地址或节点配置')
            if not is_node_source(normalized) and len(normalized) > _MAX_URL:
                raise ValueError(f'订阅地址最多 {_MAX_URL} 个字符')
        return value


class SubscriptionIn(SubscriptionPatch):
    run_now: bool = Field(default=False, strict=True)
    url: str = Field(min_length=1, max_length=MAX_SOURCE_LENGTH)
    name: str = Field(default="", max_length=100)


class SubscriptionDelete(BaseModel):
    url: str = Field(min_length=1, max_length=MAX_SOURCE_LENGTH)


def _saved_sources_response(**extra) -> dict:
    return {"ok": True, "run_started": False, "saved_only": True,
            "next_run": _state().next_run,
            "note": "已保存，下轮执行时使用新订阅源列表", **extra}


def _request_run(*, manual: bool) -> dict:
    cfg = _cfg()
    outside = not in_execution_window(cfg)
    if outside and not manual:
        return {"run_started": False, "outside_execution_window": True,
                "note": "当前不在任务执行时段内，已安排到允许的时间执行"}
    if not _start_run(manual=manual):
        return {"run_started": False, "note": "已有任务在执行，改动将在下一轮生效"}
    out = {"run_started": True}
    if outside:
        start, end = cfg.data["execution_start"], cfg.data["execution_end"]
        out["note"] = f"本次手动执行已跳过时段限制，自动任务仍只在北京时间 {start}–{end} 启动。"
    return out


def _changed_response(*, manual: bool, **extra) -> dict:
    reschedule(_state(), _cfg())
    return {"ok": True, **_request_run(manual=manual), "next_run": _state().next_run, **extra}


@app.put("/api/config")
async def api_put_config(body: SettingsIn, request: Request,
                         _user: str = Depends(_check_auth)):
    cfg = _cfg()
    # Validate on a COPY first: a rejected save must not mutate the
    # live in-memory config (an earlier bug let interval_seconds=60
    # leak into next_run computation even though the save was refused).
    data = copy.deepcopy(cfg.data)
    if body.interval_seconds is not None:
        data["interval_seconds"] = body.interval_seconds
    if body.execution_start is not None:
        data["execution_start"] = body.execution_start
    if body.execution_end is not None:
        data["execution_end"] = body.execution_end
    if body.notify_enabled is not None:
        data["notify_enabled"] = body.notify_enabled
    if body.wechat_webhook:
        data["wechat_webhook"] = body.wechat_webhook.strip()
    if body.ini_url is not None:
        data["ini_url"] = body.ini_url.strip()
    if body.subconverter_base is not None:
        data["subconverter_base"] = body.subconverter_base.strip()
    if body.output_path is not None and body.output_path.strip() != cfg.output_path:
        return JSONResponse(status_code=400, content={
            "errors": ["输出文件路径只能在服务器的 config.json 中修改"]})
    if body.purity_enabled is not None:
        data["purity_enabled"] = body.purity_enabled
    if body.purity_filter_enabled is not None:
        data["purity_filter_enabled"] = body.purity_filter_enabled
    if body.purity_threshold is not None:
        data["purity_threshold"] = body.purity_threshold
    if body.purity_workers is not None:
        data["purity_workers"] = body.purity_workers
    if body.purity_delay_screen is not None:
        data["purity_delay_screen"] = body.purity_delay_screen
    if body.check_front_enabled is not None:
        data["check_front_enabled"] = body.check_front_enabled
    if body.use_remote_subconverter is not None:
        data["use_remote_subconverter"] = body.use_remote_subconverter
    if body.merged_public_url is not None:
        data["merged_public_url"] = body.merged_public_url.strip()
    if body.fetch_proxy_url is not None:
        data["fetch_proxy_url"] = body.fetch_proxy_url.strip()
    for key in ("fetch_direct_fallback", "min_nodes_per_subscription",
                "purity_attr_mode", "attribute_ttl_hours",
                "attribute_filter_enabled", "attribute_require_residential",
                "attribute_forbid_broadcast", "attribute_group_enabled",
                "decision_retention_runs", "backend_keywords", "dynamic_exit_ttl_days", "full_scan_interval_seconds",
                "source_cache_ttl_hours", "rule_cache_ttl_hours", "exit_dedup_mode",
                "exit_dedup_max_per_exit", "purity_keep_unscored_on_rate_limit",
                "check_dns_enabled", "shuffle_test_order",
                "exit_policy", "exit_verification", "exit_dedup_enabled", "connectivity_enabled",
                "connectivity_url", "connectivity_timeout_ms", "connectivity_rounds",
                "connectivity_batch_size", "excluded_protocols", "front_scope"):
        if getattr(body, key) is not None:
            data[key] = getattr(body, key)
    if body.front_countries is not None:
        data["front_countries"] = list(dict.fromkeys(code.strip().upper() for code in body.front_countries))
    if body.front_keywords is not None:
        data["front_keywords"] = list(dict.fromkeys(word.strip().casefold() for word in body.front_keywords))
    if body.included_countries is not None:
        data["included_countries"] = list(dict.fromkeys(code.strip().upper() for code in body.included_countries))
    if body.connectivity_skip_keywords is not None:
        # Trim, drop blanks and case-insensitive duplicates; validate() checks the rest.
        keywords = []
        for k in body.connectivity_skip_keywords:
            k = k.strip()
            if k and k.lower() not in {x.lower() for x in keywords}:
                keywords.append(k)
        data["connectivity_skip_keywords"] = keywords
    if "check_front" in body.model_fields_set:
        data["check_front"] = body.check_front
    trial = Config(data=data, path=cfg.path)
    errors = trial.validate()
    if errors:
        return JSONResponse(status_code=400, content={"errors": errors})
    cfg.data = data
    cfg.save()
    if not body.run_now:
        reschedule(_state(), cfg, preserve_next=True)
        return {"ok": True, "run_started": False, "saved_only": True,
                "next_run": _state().next_run,
                "note": "已保存，下轮执行时使用新配置"}
    return _changed_response(manual="run_now" in body.model_fields_set)


def _mcii_key():
    return hmac.digest(_subscription_api_token().encode(), b'mcii-summary-v2', 'sha256').hex()


def _check_mcii(request: Request):
    if not secrets.compare_digest(request.headers.get('authorization', '').encode(), ('Bearer ' + _mcii_key()).encode()):
        raise HTTPException(401, '查重码无效')


@app.get('/api/mcii/manager')
async def mcii_manager(_user: str = Depends(_check_auth)):
    return app.state.mcii.view()


@app.post('/api/mcii/manager/{action}')
async def mcii_action(action: str, body: dict, _user: str = Depends(_check_auth)):
    try:
        return await app.state.mcii.action(action, body)
    except ReviewError as error:
        raise HTTPException(400, str(error)) from None
    except (KeyError, ValueError, TypeError, AttributeError, RuntimeError, IndexError):
        raise HTTPException(400, '请求或原站数据异常，请刷新后重试') from None
    except OSError:
        raise HTTPException(500, '本地保存失败，请检查存储') from None


@app.get('/api/mcii/key')
async def mcii_key(_user: str = Depends(_check_auth)):
    return {'key': _mcii_key()}


@app.get('/api/mcii/follow.user.js')
async def mcii_script():
    origin = runtime.public_base()
    if not origin:
        raise HTTPException(503, '未配置公开服务地址')
    script = (_ADMIN_PAGE.parent / 'follow.user.js').read_text(encoding='utf-8')
    return PlainTextResponse(script.replace('__HOST__', origin[8:].split(':')[0]).replace('__ORIGIN__', origin),
                             media_type='application/javascript')


@app.get('/api/mcii/summary')
async def mcii_summary(_auth=Depends(_check_mcii)):
    rows = _cfg().subscriptions
    cache = mcii.read(_cfg())
    owners, missing = mcii.lookup(rows, cache)
    names = {}
    for row in rows:
        for follow in cache.get(mcii.fingerprint(row['url']), {}).get('follows', []):
            number = follow['source_id']
            if number not in names or names[number] == f'来源 #{number}':
                names[number] = follow['name']
    return {'items': [{'source_id': number, 'name': names[number], 'owners': owners[number]}
                      for number in sorted(owners)], 'missing': missing}


class MciiPreview(BaseModel):
    urls: list[str] = Field(max_length=MAX_SUBSCRIPTIONS)
    exclude: str = ''
    mcii_cookie: str = Field(default='', max_length=16384, repr=False)
    mcii_clear: bool = False


async def _mcii_review(urls, body, exclude='', saving=False):
    cfg = _cfg()
    previous = next((row['url'] for row in cfg.subscriptions if row['id'] == exclude), '')
    updates = await mcii.prepare(cfg, urls, body.mcii_cookie, previous, body.mcii_clear)
    existing = [row for row in cfg.subscriptions if row['id'] != exclude]
    rows = [{'url': url, 'id': f'draft-{index}', 'name': f'本次第 {index} 条'}
            for index, url in enumerate(filter(mcii.fingerprint, urls), 1)]
    mcii.describe(rows, existing + rows, mcii.read(cfg) | updates)
    items = [row['mcii'] for row in rows]
    warnings = [f"【{owner}】已经包含了「{follow['name']}」订阅源（#{follow['source_id']}）"
                for item in items for follow in item['follows'] for owner in follow['owners']]
    confirmation = hmac.digest(_mcii_key().encode(), repr(warnings).encode(), 'sha256').hex() if warnings else ''
    if saving and warnings and body.mcii_confirm != confirmation:
        raise HTTPException(409, '\n'.join(warnings) + '，请重新查重并确认保存')
    return updates, {'items': items, 'confirmation': confirmation}


@app.post('/api/mcii/preview')
async def mcii_preview(body: MciiPreview, _user: str = Depends(_check_auth)):
    _, result = await _mcii_review(body.urls, body, body.exclude)
    return result


@app.post('/api/subscriptions/refresh-counts')
async def refresh_source_counts(_user: str = Depends(_check_auth)):
    cfg, state = _cfg(), _state()
    sources = [dict(row) for row in cfg.enabled_subscriptions]
    limit = asyncio.Semaphore(5)
    async with make_client(timeout=15, cfg=cfg) as client:
        client.merge_min_nodes = 0
        # Ignore the publication threshold for counts, but still revoke a rejected source.
        client.merge_source_cache_ttl_hours = 0

        async def count_nodes(source):
            async with limit:
                try:
                    nodes = await fetch_subscription(source['url'], client, timeout=15, sub_id=source['id'])
                except FetchError:
                    return False
                if not any(row['id'] == source['id'] and row['url'] == source['url'] for row in cfg.subscriptions):
                    return False
                state.record_count(source, len(nodes))
                return True

        results = await asyncio.gather(*(count_nodes(source) for source in sources))
    persist_state(cfg, state)
    return {'updated': sum(results), 'failed': results.count(False)}


@app.post("/api/subscriptions")
async def api_add_subscription(body: SubscriptionIn,
                               _user: str = Depends(_check_subscription_api_auth)):
    cfg = _cfg()
    if len(cfg.subscriptions) >= MAX_SUBSCRIPTIONS:
        raise HTTPException(status_code=400,
                            detail=f"订阅源数量已达上限 {MAX_SUBSCRIPTIONS}")
    try:
        urls, imported = import_sources(body.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    updates = {}
    if (body.mcii_cookie or body.mcii_clear or body.mcii_confirm) and any(map(mcii.fingerprint, urls)):
        updates, _ = await _mcii_review(urls, body, saving=True)
    if len(cfg.subscriptions) + len(urls) > MAX_SUBSCRIPTIONS:
        raise HTTPException(status_code=400,
                            detail=f"新增后订阅源数量超过上限 {MAX_SUBSCRIPTIONS}，请减少地址数量")
    existing = {source_identity(s.get("url", "")) for s in cfg.subscriptions}
    for index, url in enumerate(urls, 1):
        identity = source_identity(url)
        if identity in existing:
            raise HTTPException(status_code=400,
                                detail=f"第 {index} 个来源与已保存来源或本次输入重复，请移除重复项后重试")
        existing.add(identity)
    updated = now_cst().strftime('%Y-%m-%d %H:%M:%S')
    options = body.model_dump(include={"min_nodes", "backend"}, exclude_none=True)
    sources = [{"id": cfg.new_subscription_id(), "url": url, "updated_at": updated, **options,
                "name": body.name.strip(), "enabled": True} for url in urls]
    cfg.data.setdefault("subscriptions", []).extend(sources)
    if 'imported_nodes' in imported:
        _state().record_count(sources[0], imported['imported_nodes'])
        persist_state(cfg, _state())
    if updates:
        mcii.save(cfg, updates)
    cfg.save()
    imported["added_subscriptions"] = len(sources)
    if not body.run_now:
        return _saved_sources_response(**imported)
    return _changed_response(manual=True, **imported)


@app.delete("/api/subscriptions")
async def api_delete_subscription_source(body: SubscriptionDelete,
                                         _user: str = Depends(_check_subscription_api_auth)):
    """Remove a source by content; never trigger a run or change its schedule."""
    try:
        url, _ = import_source(body.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    cfg = _cfg()
    identity = source_identity(url)
    remaining = [s for s in cfg.subscriptions
                 if source_identity(s.get("url", "")) != identity]
    deleted = len(cfg.subscriptions) - len(remaining)
    if not deleted:
        raise HTTPException(status_code=404, detail="未找到该订阅源")
    cfg.data["subscriptions"] = remaining
    cfg.save()
    if mcii.fingerprint(url):
        mcii.save(cfg)
    return _saved_sources_response(deleted_subscriptions=deleted)


@app.get("/api/subscriptions/{sub_id}")
async def api_get_subscription(sub_id: str, _user: str = Depends(_check_auth)):
    source = next((s for s in _cfg().subscriptions if s.get("id") == sub_id), None)
    if source is None:
        raise HTTPException(status_code=404, detail="subscription not found")
    return source


@app.delete("/api/subscriptions/{sub_id}")
async def api_delete_subscription(sub_id: str,
                                  run_now: bool = False,
                                  _user: str = Depends(_check_auth)):
    cfg = _cfg()
    before = len(cfg.subscriptions)
    removed_mcii = any(row['id'] == sub_id and mcii.fingerprint(row['url']) for row in cfg.subscriptions)
    cfg.data["subscriptions"] = [s for s in cfg.subscriptions
                                 if s.get("id") != sub_id]
    if len(cfg.subscriptions) == before:
        raise HTTPException(status_code=404, detail="subscription not found")
    cfg.save()
    if removed_mcii:
        mcii.save(cfg)
    if not run_now:
        return _saved_sources_response(deleted_subscriptions=before - len(cfg.subscriptions))
    return _changed_response(manual=True)


@app.patch("/api/subscriptions/{sub_id}")
async def api_patch_subscription(sub_id: str, body: SubscriptionPatch,
                                _user: str = Depends(_check_auth)):
    cfg = _cfg()
    target = next((s for s in cfg.subscriptions if s.get("id") == sub_id), None)
    if target is None:
        raise HTTPException(status_code=404, detail="subscription not found")
    imported = {}
    url = target['url']
    if body.url:
        try:
            url, imported = import_source(body.url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
    old_url = target['url']
    updates = {}
    if mcii.fingerprint(url) and (body.mcii_cookie or body.mcii_clear or body.mcii_confirm):
        updates, _ = await _mcii_review([url], body, sub_id, saving=True)
        if not any(row is target and row['url'] == old_url for row in cfg.subscriptions):
            raise HTTPException(409, '订阅已变化，请刷新后重试')
    if body.url:
        identity = source_identity(url)
        if any(s is not target and source_identity(s.get("url", "")) == identity
               for s in cfg.subscriptions):
            raise HTTPException(status_code=400, detail="subscription already exists")
        target["url"] = url
        if 'imported_nodes' in imported:
            _state().record_count(target, imported['imported_nodes'])
            persist_state(cfg, _state())
    managed = False
    if body.enabled is not None:
        target["enabled"] = body.enabled
        manager = getattr(app.state, 'mcii', None)
        if manager and manager.cfg is cfg:
            for account in manager.accounts.values():
                if account.get('local') == sub_id:
                    managed = True
                    account['auto'] = False
                    manager.save()
    if body.name is not None:
        target["name"] = body.name.strip()
    options = body.model_dump(include={"min_nodes", "backend"}, exclude_unset=True)
    for key, value in options.items():
        if value is None:
            target.pop(key, None)
        else:
            target[key] = value
    if body.name is not None or body.url or body.enabled is not None or options:
        target['updated_at'] = now_cst().strftime('%Y-%m-%d %H:%M:%S')
    if updates or (mcii.fingerprint(old_url) and url != old_url):
        mcii.save(cfg, updates)
    cfg.save()
    if managed and body.url is None and not options:
        return _saved_sources_response()
    # A display-name edit changes no pipeline inputs or schedule.
    if body.url is None and body.enabled is None and not options:
        return {"ok": True, "run_started": False,
                "next_run": _state().next_run}
    return _changed_response(manual=False, **imported)


@app.post("/api/run")
async def api_run_now(_user: str = Depends(_check_auth)):
    result = _request_run(manual=True)
    if not result["run_started"]:
        return {"ok": False, "error": "a round is already running"}
    return {"ok": True, **result}


@app.post("/api/run/cancel")
async def api_cancel_run(run_id: str, _user: str = Depends(_check_auth)):
    state = _state()
    if not state.running or not state.progress or not state.progress.request_cancel(run_id):
        raise HTTPException(status_code=409, detail="当前任务无法终止，请刷新进度")
    return {"ok": True}


@app.post("/api/run/finish")
async def api_finish_run(run_id: str, _user: str = Depends(_check_auth)):
    state = _state()
    if not state.running or not state.progress or not state.progress.request_finish(run_id):
        raise HTTPException(status_code=409, detail="当前任务无法提前结束，请刷新进度")
    return {"ok": True}


@app.post("/api/reapply")
async def api_reapply(_user: str = Depends(_check_auth)):
    """Re-apply the current ini to the current published file,
    without re-testing purity. The result lands in /api/status
    (last_run, kind="reapply")."""
    from app.pipeline import reapply_rules
    state = _state()
    if state.running or state.lock.locked():
        return {"ok": False, "error": "a round is already running"}
    _spawn(reapply_rules(_cfg(), state))
    return {"ok": True, "reapply_started": True}


@app.get("/api/ini")
async def api_ini(refresh: bool = False, summary: bool = False, _user: str = Depends(_check_auth)):
    """The live ini's exclude_remarks (read-only), plus which nodes the
    last run filtered with it. The ini text is cached for 5 minutes
    (``?refresh=1`` bypasses the cache)."""
    global _ini_cache
    from app.converter import parse_ini
    from app.fetcher import fetch_text, make_client
    url = _cfg().ini_url
    now = time.monotonic()
    if (not refresh and _ini_cache and _ini_cache[0] == url
            and now - _ini_cache[1] < _INI_CACHE_TTL):
        ini_text = _ini_cache[2]
    else:
        try:
            async with make_client(timeout=30, cfg=_cfg()) as client:
                ini_text = await fetch_text(url, client)
        except Exception as e:  # noqa: BLE001 - surfaced to the admin page
            return {"ok": False, "error": str(e)[:300]}
        _ini_cache = (url, now, ini_text)
    ini = parse_ini(ini_text)
    last = (_state().last_run or {})
    return {"ok": True,
            "exclude_remarks": ini.exclude_regex,
            "prefilter_excluded": last.get("prefilter_excluded", 0),
            "prefilter_excluded_names":
                [] if summary else last.get("prefilter_excluded_names", [])}


class ScoreEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    ip: str = Field(max_length=64)
    score: int | None = None
    cf_score: int | None = None
    ig_score: int | None = None


class ScoreIngestItem(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    ip: str = Field(min_length=1, max_length=64)
    score: int = Field(ge=0, le=100, strict=True)
    updated_at: str = Field(min_length=1, max_length=64)

    @field_validator("updated_at")
    @classmethod
    def normalize_updated_at(cls, value):
        stamp = value.strip().replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(stamp)
        except (TypeError, ValueError):
            raise ValueError("updated_at 必须是带时区的 ISO 8601 时间") from None
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("updated_at 必须包含时区")
        normalized = parsed.astimezone(CST)
        age = now_cst() - normalized
        if age < timedelta(0):
            raise ValueError("updated_at 不能晚于当前时间")
        if age >= timedelta(hours=24):
            raise ValueError("updated_at 不能早于 24 小时")
        return normalized.isoformat()


class ScoreIngestBatch(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    scores: list[ScoreIngestItem] = Field(min_length=1, max_length=500)

    @field_validator("scores")
    @classmethod
    def unique_ips(cls, value):
        seen = set()
        for item in value:
            ip = normalized_ip(item.ip)
            if not ip:
                raise ValueError("每个 ip 都必须是有效的 IPv4 或 IPv6 地址")
            if ip in seen:
                raise ValueError(f"评分列表包含重复出口 IP {ip}")
            seen.add(ip)
        return value


class DynamicClear(BaseModel):
    scope: Literal['node', 'all']
    id: str | None = Field(None, pattern='^[a-f0-9]{64}$')


@app.get('/api/dynamic-exits')
def api_dynamic_exits(q: str = Query('', max_length=256), page: int = Query(1, ge=1),
                      size: int = Query(20, ge=1, le=100), _user: str = Depends(_check_auth)):
    try:
        return ExitHistory(_cfg()).page(q, page, size)
    except (OSError, ValueError):
        raise HTTPException(503, '读取动态出口缓存失败') from None


@app.post('/api/dynamic-exits/clear')
def api_clear_dynamic(payload: DynamicClear, _user: str = Depends(_check_auth)):
    if (payload.scope == 'node') != bool(payload.id):
        raise HTTPException(400, '清理范围与节点标识不匹配')
    state = _state()
    if state.running or not state.lock.acquire(blocking=False):
        raise HTTPException(409, '检测结束后才能解除动态标记')
    try:
        return {'ok': True, 'cleared': ExitHistory(_cfg()).clear_dynamic(payload.id)}
    except (OSError, ValueError):
        raise HTTPException(503, '解除动态标记失败') from None
    finally:
        state.lock.release()


@app.get("/api/score-cache")
def api_score_page(q: str = Query("", max_length=256), page: int = Query(1, ge=1),
                   size: int = Query(20, ge=1, le=100), country: str = Query("", max_length=7),
                   comparison: Literal["lt", "gt"] = "lt", threshold: float | None = Query(None, ge=0, le=100),
                   _user: str = Depends(_check_auth)):
    try:
        return score_page(_cfg(), q, page, size, country, comparison, threshold)
    except (OSError, sqlite3.Error):
        raise HTTPException(503, "读取评分缓存失败，请稍后重试") from None


@app.post("/api/score-cache")
@app.put("/api/score-cache")
def api_save_score(payload: ScoreEntry, request: Request, _user: str = Depends(_check_auth)):
    ip = normalized_ip(payload.ip)
    if not ip:
        raise HTTPException(400, "请输入有效的出口 IPv4 或 IPv6 地址")
    scores = {key: getattr(payload, key) for key in METRICS}
    if all(value is None for value in scores.values()):
        raise HTTPException(400, "请至少填写一项评分")
    if any(value is not None and not valid_score(key, value) for key, value in scores.items()):
        raise HTTPException(400, "纯净度和 CF 需为 0–100 的整数，IG 需为 1–99 的整数")
    return _change_scores(ip, scores, request.method == "POST")


@app.post("/api/ippure-scores")
def api_ingest_ippure_scores(payload: ScoreIngestBatch,
                             _user: str = Depends(_check_score_ingest_api_auth)):
    state = _state()
    if state.running or not state.lock.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="检测结束后才能录入 IPPure 评分")
    try:
        normalized = [(normalized_ip(item.ip), item.score, item.updated_at) for item in payload.scores]
        with closing(ScoreCache(_cfg().path.parent)) as cache:
            if cache.failed or cache._db is None:
                raise HTTPException(status_code=503, detail="IPPure 评分缓存不可用")
            saved_at = now_cst().isoformat()
            expires_at = min(
                datetime.fromisoformat(updated_at) + timedelta(hours=24)
                for _, _, updated_at in normalized
            ).isoformat()
            try:
                with cache._db:
                    cache._db.executemany(
                        """INSERT INTO scores (ip, metric, method, score, country, checked_at)
                        VALUES (?, 'score', 'fraud-v1', ?, NULL, ?)
                        ON CONFLICT(ip, metric) DO UPDATE SET
                        method=excluded.method, score=excluded.score,
                        country=COALESCE(excluded.country, scores.country),
                        checked_at=excluded.checked_at""",
                        [(ip, score, updated_at) for ip, score, updated_at in normalized],
                    )
            except sqlite3.Error as error:
                log.warning("external IPPure score ingest failed: %s", type(error).__name__)
                raise HTTPException(status_code=503, detail="IPPure 评分写入失败，请稍后重试") from None
        return {"ok": True, "accepted": len(normalized),
                "saved_at": saved_at, "expires_at": expires_at,
                "saved_only": True, "subscription_updated": False,
                "refresh_on_subscription_pull": True, "run_started": False,
                "note": "评分已保存，Clash Verge 下次拉取订阅时自动更新分数",
                "items": [{"ip": ip, "score": score, "updated_at": updated_at,
                           "expires_at": (datetime.fromisoformat(updated_at)
                                           + timedelta(hours=24)).isoformat()}
                          for ip, score, updated_at in normalized]}
    finally:
        state.lock.release()


@app.post("/api/score-cache/clear")
def api_clear_score_cache(payload: ScoreCacheClear, _user: str = Depends(_check_auth)):
    ip = normalized_ip(payload.ip)
    if payload.scope == "ip" and not ip:
        raise HTTPException(status_code=400, detail="请输入有效的出口 IPv4 或 IPv6 地址")
    if payload.scope == "all" and payload.ip is not None:
        raise HTTPException(status_code=400, detail="清空全部评分缓存时不能指定 IP")
    return _change_scores(ip)


def _change_scores(ip, scores=None, create=False):
    state = _state()
    if state.running or not state.lock.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="任务执行中，请在结束后修改评分缓存")
    try:
        return {"ok": True, **change_score_cache(_cfg(), ip, scores, create)}
    except CacheConflict as error:
        raise HTTPException(409, str(error)) from None
    except (OSError, ValueError, sqlite3.Error) as error:
        log.warning("score cache clear failed: %s", type(error).__name__)
        raise HTTPException(status_code=503, detail="修改评分缓存失败，请检查缓存文件和写入权限后重试") from None
    finally:
        state.lock.release()


@app.get("/api/availability")
async def api_availability(_user: str = Depends(_check_auth)):
    """Availability records: how many nodes are tracked, and which
    are currently omitted (3 consecutive failed rounds). Names only,
    no credentials."""
    from app.availability import load_availability, omitted_nodes
    records = load_availability(_cfg())
    return {"tracked": len(records), "omitted": omitted_nodes(records)}


@app.post("/api/availability/clear")
async def api_clear_availability(_user: str = Depends(_check_auth)):
    """Clear all availability records. Omitted nodes come back into
    the next round's output (and start counting failures from 0).
    Does NOT trigger a run."""
    from app.availability import clear_availability
    return {"ok": True, "cleared": clear_availability(_cfg())}


app.include_router(create_nodes_router(_cfg, _state, _check_auth))


def main() -> None:
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    # httpx logs every request URL at INFO — that would put the full
    # subscription URLs (tokens) and one line per node check into the
    # journal. Keep only warnings.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    port = int(os.environ.get("PORT", "18080"))
    # No access log: request paths carry the subscription token.
    uvicorn.run("app.web:app", host="127.0.0.1", port=port, log_level="info",
                access_log=False)
