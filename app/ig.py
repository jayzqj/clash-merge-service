"""IG Systems Cloudflare Bot Score, expressed as risk on the selected exit."""
from __future__ import annotations

import threading
import time

from curl_cffi import CurlInfo, requests

from app.ippure import CHROME_HEADERS, CF_TIMEOUT, checked_exit_ip
from app.processes import STOPPING
from app.purity_diagnostics import InvalidScore, PurityCooldown, score_step

IG_ORIGIN = "https://demo-api.cloudflare-integrity.com"
IG_MIN_INTERVAL = 1.0


class IGRiskClient:
    """Share pacing across a round's workers, never connections across nodes."""

    def __init__(self, cooldown=None):
        self._lock = threading.Lock()
        self._next_check = 0.0
        self.cooldown = cooldown or PurityCooldown()

    def _get(self, session, path, stage, address):
        with score_step(stage, address):
            response = session.get(IG_ORIGIN + path)
        with score_step(stage, address, response):
            if response.status_code != 200:
                response.raise_for_status()
                raise ValueError("IG 检测响应状态异常")
        return response

    def check(self, proxy_url: str, expected_ip: str | None = None) -> dict:
        with self._lock:
            if STOPPING.wait(max(0, self._next_check - time.monotonic())):
                return {}
            cooldown = self.cooldown.remaining(expected_ip)
            if cooldown:
                return {"ig_score_cooldown": cooldown}
            self._next_check = time.monotonic() + IG_MIN_INTERVAL

        with requests.Session(proxy=proxy_url, trust_env=False, timeout=CF_TIMEOUT,
                              allow_redirects=False, curl_infos=[CurlInfo.CONN_ID],
                              impersonate="chrome", default_headers=False, headers=CHROME_HEADERS) as session:
            trace = self._get(session, "/cdn-cgi/trace", "查询 IG 出口", expected_ip)
            with score_step("核对 IG 出口", expected_ip, trace):
                address = next((line[3:] for line in trace.text.splitlines()
                                if line.startswith("ip=")), None)
                exit_ip = checked_exit_ip(address, expected_ip)
            if STOPPING.is_set():
                return {}
            cooldown = self.cooldown.remaining(exit_ip)
            if cooldown:
                return {"ig_score_cooldown": cooldown, "ig_exit_ip": exit_ip}
            response = self._get(session, "/api/bot", "请求 IG 评分", exit_ip)
            with score_step("核对 IG 连接", exit_ip, response):
                connection = trace.infos.get(CurlInfo.CONN_ID, -1)
                if connection < 0 or response.infos.get(CurlInfo.CONN_ID) != connection:
                    raise ValueError("IG 评分与出口检查未使用同一连接")
            with score_step("解析评分响应", exit_ip, response):
                data = response.json()
                bot_score = data.get("score") if isinstance(data, dict) else None
                if type(bot_score) is not int or not 1 <= bot_score <= 99:
                    raise InvalidScore("IG 没有返回有效的 Cloudflare Bot Score")
            return {"ig_measured": True, "ig_score": 100 - bot_score,
                    "ig_exit_ip": exit_ip}
