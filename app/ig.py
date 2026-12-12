"""IG Systems Cloudflare Bot Score, expressed as risk on the selected exit."""
from __future__ import annotations

import threading
import time

from curl_cffi import CurlInfo, requests

from app.ippure import CF_REQUEST_HEADERS, CF_TIMEOUT, checked_exit_ip
from app.processes import STOPPING

IG_ORIGIN = "https://demo-api.cloudflare-integrity.com"
IG_MIN_INTERVAL = 1.0


class IGRiskClient:
    """Share pacing across a round's workers, never connections across nodes."""

    def __init__(self):
        self._lock = threading.Lock()
        self._next_check = 0.0
        self.paused = False

    def _get(self, session, path):
        response = session.get(IG_ORIGIN + path)
        if response.status_code in (401, 403, 429):
            self.paused = True
        if response.status_code != 200:
            response.raise_for_status()
            raise ValueError("IG 检测响应状态异常")
        return response

    def check(self, proxy_url: str, expected_ip: str | None = None) -> dict:
        with self._lock:
            if self.paused or STOPPING.wait(max(0, self._next_check - time.monotonic())):
                return {}
            if self.paused:
                return {}
            self._next_check = time.monotonic() + IG_MIN_INTERVAL

        with requests.Session(proxy=proxy_url, trust_env=False, timeout=CF_TIMEOUT,
                              allow_redirects=False, curl_infos=[CurlInfo.CONN_ID],
                              impersonate="chrome", headers=CF_REQUEST_HEADERS) as session:
            trace = self._get(session, "/cdn-cgi/trace")
            address = next((line[3:] for line in trace.text.splitlines()
                            if line.startswith("ip=")), None)
            exit_ip = checked_exit_ip(address, expected_ip)
            if self.paused or STOPPING.is_set():
                return {}
            response = self._get(session, "/api/bot")
            connection = trace.infos.get(CurlInfo.CONN_ID, -1)
            if connection < 0 or response.infos.get(CurlInfo.CONN_ID) != connection:
                raise ValueError("IG 评分与出口检查未使用同一连接")
            data = response.json()
            bot_score = data.get("score") if isinstance(data, dict) else None
            if type(bot_score) is not int or not 1 <= bot_score <= 99:
                raise ValueError("IG 没有返回有效的 Cloudflare Bot Score")
            return {"ig_measured": True, "ig_score": 100 - bot_score,
                    "ig_exit_ip": exit_ip}
