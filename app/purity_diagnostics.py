"""Purity request backoff and per-node diagnostics for the admin report."""
from __future__ import annotations

import math
import threading
import time
from collections import Counter
from contextlib import contextmanager
from datetime import timezone
from email.utils import parsedate_to_datetime

import httpx
from curl_cffi.requests import exceptions as curl_errors

from app.merge import dedup_key

SERVER_ERROR_WINDOW = 60
SERVER_ERROR_EXITS = 3
GLOBAL_COOLDOWN = 30
DEFAULT_RATE_DELAY = 60


def retry_delay(value: str) -> int | None:
    value = value.strip()
    if not value:
        return None
    try:
        if value.isascii() and value.isdecimal():
            digits = value.lstrip("0")
            if len(digits) <= 15:
                return int(digits or "0")
            return None
        when = parsedate_to_datetime(value)
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return max(0, math.ceil(when.timestamp() - time.time()))
    except (ValueError, TypeError, OverflowError, OSError):
        return None


class PurityCooldown:
    """One service-wide gate for fresh probes. Cached scores bypass it."""

    def __init__(self):
        self.lock = threading.Lock()
        self.exits = {}
        self.errors = {}
        self.until = 0
        self.rate_limit_until = 0

    def remaining(self, address):
        with self.lock:
            now = time.monotonic()
            deadline, limit_deadline = self.exits.get(address, (0, 0))
            if deadline <= now:
                self.exits.pop(address, None)
            if max(self.until, deadline) > now:
                return {"reason": "评分服务全局冷却" if self.until >= deadline else "出口等待重试",
                        "rate_limited": max(self.rate_limit_until, limit_deadline) > now,
                        "seconds": math.ceil(max(self.until, deadline) - now)}
        return None

    def success(self):
        with self.lock:
            self.errors.clear()

    def failed(self, address, failure, *, shared_limit=False):
        if failure["source"] != "评分接口":
            return
        code = failure["status"]
        limited = code == 429 or "Cloudflare 验证页" in failure.get("reason", "")
        delay = retry_delay(failure.get("retry_after", ""))
        if code == 429 and delay is None:
            delay = DEFAULT_RATE_DELAY
        with self.lock:
            now = time.monotonic()
            if delay and shared_limit:
                self.until = max(self.until, now + delay)
                if limited:
                    self.rate_limit_until = max(self.rate_limit_until, now + delay)
                failure["global_seconds"] = delay
            elif delay:
                self.exits = {key: ends for key, ends in self.exits.items() if ends[0] > now}
                deadline, limit_deadline = self.exits.get(address, (0, 0))
                if limited:
                    limit_deadline = max(limit_deadline, now + delay)
                self.exits[address] = (max(deadline, now + delay), limit_deadline)
                failure["wait_seconds"] = delay
            if not code or not 500 <= code <= 599:
                self.errors.clear()
                return
            if not address or self.until > now:
                return
            self.errors = {key: stamp for key, stamp in self.errors.items() if now - stamp < SERVER_ERROR_WINDOW}
            self.errors[address] = now
            if len(self.errors) >= SERVER_ERROR_EXITS:
                self.until = now + GLOBAL_COOLDOWN
                self.errors.clear()
                failure["global_seconds"] = GLOBAL_COOLDOWN


class InvalidScore(ValueError):
    pass


class CloudflareIPMismatch(ValueError):
    """The observed IP differs from the node's confirmed exit."""


class ScoreRequestError(ValueError):
    def __init__(self, detail):
        super().__init__(detail["error"])
        self.detail = detail


@contextmanager
def score_step(stage, address, response=None, *, gateway=False):
    try:
        yield
    except ScoreRequestError:
        raise
    except Exception as exc:
        detail = failure_detail(stage, exc, response, 1, address)
        if gateway:
            detail["gateway"] = True
        raise ScoreRequestError(detail) from exc


def failure_detail(stage, exc, response, attempt, address):
    if isinstance(exc, ScoreRequestError):
        return exc.detail
    if isinstance(exc, (httpx.HTTPStatusError, curl_errors.RequestException)) and exc.response is not None:
        response = exc.response
    status = getattr(response, "status_code", None) or None
    if stage == "切换节点" or isinstance(exc, (httpx.LocalProtocolError, httpx.InvalidURL,
                                              httpx.UnsupportedProtocol, httpx.PoolTimeout,
                                              curl_errors.InvalidURL, curl_errors.SessionClosed,
                                              curl_errors.ImpersonateError)):
        source = "本地检测程序"
    elif isinstance(exc, CloudflareIPMismatch) or stage == "核对 IG 连接":
        source = "评分链路（未定位）"
    elif status == 407 or isinstance(exc, (httpx.ProxyError, curl_errors.ProxyError)):
        source = "代理节点"
    elif isinstance(exc, (httpx.RequestError, curl_errors.RequestException)) and not (status and status >= 300):
        source = "评分链路（未定位）"
    elif status:
        source = "评分接口"
    else:
        source = "本地检测程序"
    kind = type(exc).__name__
    if isinstance(exc, CloudflareIPMismatch):
        kind = "出口 IP 不一致"
    elif stage == "解析评分响应":
        kind = "响应不是有效 JSON" if not isinstance(exc, InvalidScore) else "缺少有效分数"
    elif status and 200 <= status < 300 and isinstance(exc, ValueError):
        kind = str(exc)
    elif status and status >= 300:
        kind = f"HTTP {status}" + (" 限流" if status == 429 else "")
    detail = {"attempt": attempt, "stage": stage, "source": source, "status": status,
              "reason": f"{source} · {kind}", "error": str(exc), "exit_ip": address}
    if status:
        detail["response"] = response.text
        if "Retry-After" in response.headers:
            detail["retry_after"] = response.headers["Retry-After"]
    return detail


def score_issues(proxies, records, metric="purity"):
    prefix = "" if metric == "purity" else metric + "_"
    field = prefix + "score"
    issues = []
    for proxy in proxies:
        record = records[dedup_key(proxy)]
        failures = record.get(field + "_failures", [])
        cooldown = record.get(field + "_cooldown")
        if not record.get("connected") or not (failures or cooldown):
            continue
        if record.get(prefix + "measured"):
            outcome = "重试成功"
        elif record.get("score_source") == "ipquery_fallback":
            outcome = "采用 IPQuery 备用分"
        elif record.get("score_source") == "expired_cache":
            outcome = "采用 IPPure 过期缓存"
        elif record.get(field) is not None:
            outcome = "采用缓存"
        else:
            outcome = "无分数"
        issues.append({"name": proxy["name"], "exit_ip": record.get(prefix + "exit_ip") or record.get("exit_ip"),
                       "reason": failures[-1]["reason"] if failures else cooldown["reason"],
                       "retries": max(0, record.get(prefix + "attempts", 0) - 1), "outcome": outcome,
                       "failures": failures, "cooldown": cooldown})
    return issues


def issue_reasons(item):
    return list(dict.fromkeys(failure["reason"] for failure in item.get("failures", []))) or [item["reason"]]


def issue_summary(issues):
    counts = Counter(reason for item in issues for reason in issue_reasons(item))
    return [{"reason": reason, "count": count} for reason, count in counts.most_common()]
