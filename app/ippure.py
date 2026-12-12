"""IPPure Cloudflare Bot Management risk score lookup."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import time

import httpx
from curl_cffi import requests as curl_requests

CF_SUMMARY_URL = "https://cf.999831.xyz/api/cf-summary"
CF_GATEWAY_URL = "https://api.123169.xyz/api/gateway/cf"
CF_TIMEOUT = 10
CF_CHROME_MAJOR = 158
CF_SCORE_METHOD = f"chrome-tls-win{CF_CHROME_MAJOR}-zh-CN"
CF_REQUEST_HEADERS = {
    "Accept": "*/*",
    "Accept-Language": "zh-CN,zh;q=0.9",
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        f"(KHTML, like Gecko) Chrome/{CF_CHROME_MAJOR}.0.0.0 Safari/537.36"
    ),
    "Sec-CH-UA": (
        f'"Chromium";v="{CF_CHROME_MAJOR}", "Not.A/Brand";v="24", '
        f'"Google Chrome";v="{CF_CHROME_MAJOR}"'
    ),
    "Sec-CH-UA-Mobile": "?0",
    "Sec-CH-UA-Platform": '"Windows"',
}
_MAX_HANDSHAKE_ATTEMPTS = 5


class CloudflareIPMismatch(ValueError):
    """The CF result belongs to an IP different from the selected node."""


def checked_exit_ip(result_ip, expected_ip: str | None) -> str:
    try:
        address = ipaddress.ip_address(str(result_ip))
    except ValueError:
        raise ValueError("Cloudflare 检测没有返回有效的出口 IP") from None
    if expected_ip:
        try:
            expected = ipaddress.ip_address(str(expected_ip))
        except ValueError:
            expected = None
        if address != expected:
            raise CloudflareIPMismatch("Cloudflare 检测出口 IP 不一致")
    return str(address)


def _encrypt_gateway_body(body: bytes, token: str) -> bytes:
    """Match IPPure's Web Crypto AES-CBC request wrapper."""
    try:
        from cryptography.hazmat.primitives import padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as exc:
        raise RuntimeError("Cloudflare 检测需要 cryptography 依赖") from exc
    key = hashlib.sha256(token.encode("utf-8")).digest()
    iv = os.urandom(16)
    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded = padder.update(body) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return iv + encryptor.update(padded) + encryptor.finalize()


class IppureSecureAPI:
    """Small client for the signed, encrypted IPPure gateway API."""

    def __init__(self, timeout: float = CF_TIMEOUT,
                 client: httpx.Client | None = None):
        self._client = client or httpx.Client(timeout=timeout, trust_env=False)
        self._owns_client = client is None
        self._key: str | None = None
        self._clock_offset_ms = 0

    def post_binary(self, url: str, body: bytes) -> httpx.Response:
        headers = {
            **CF_REQUEST_HEADERS,
            "Content-Type": "application/octet-stream",
            "Origin": "https://ippure.com",
            "Referer": "https://ippure.com/cloudflare",
        }
        for _ in range(_MAX_HANDSHAKE_ATTEMPTS):
            request_headers = dict(headers)
            sent_body = body
            if self._key:
                timestamp = int(time.time() * 1000 + self._clock_offset_ms)
                body_text = body.decode("utf-8", errors="replace")
                message = f"POST-{url}-{body_text}-{timestamp}".encode("utf-8")
                signature = hmac.new(self._key.encode("utf-8"), message,
                                     hashlib.sha256).hexdigest()
                token = f"{timestamp}-{signature}"
                request_headers["x-k"] = self._key
                request_headers["x-t"] = token
                sent_body = _encrypt_gateway_body(body, token)

            response = self._client.post(url, content=sent_body,
                                         headers=request_headers)
            next_key = response.headers.get("x-k")
            if not next_key:
                return response

            self._key = next_key
            server_time = response.headers.get("x-t")
            if server_time:
                try:
                    self._clock_offset_ms = int(server_time) - int(time.time() * 1000)
                except ValueError:
                    pass

        raise RuntimeError("IPPure 网关握手重试次数超限")

    def close(self) -> None:
        if self._owns_client:
            self._client.close()


class CloudflareRiskClient:
    """Fetch an IPPure risk summary through a node and decode its payload."""

    def __init__(self, timeout: float = CF_TIMEOUT,
                 api: IppureSecureAPI | None = None):
        self.timeout = timeout
        self.api = api or IppureSecureAPI(timeout=timeout)
        self._owns_api = api is None

    def check(self, proxy_url: str, expected_ip: str | None = None) -> dict:
        response = curl_requests.get(
            CF_SUMMARY_URL,
            proxy=proxy_url,
            timeout=self.timeout,
            impersonate="chrome",
            headers={**CF_REQUEST_HEADERS, "Referer": "https://cf.999831.xyz/page/test-page"},
        )
        response.raise_for_status()

        decoded = self.api.post_binary(CF_GATEWAY_URL, response.content)
        decoded.raise_for_status()
        data = decoded.json()
        score = data.get("risk_score")
        if type(score) is not int or not 0 <= score <= 100:
            raise ValueError("IPPure 没有返回有效的 Cloudflare 风险指数")

        return {"cf_measured": True, "cf_score": score,
                "cf_method": CF_SCORE_METHOD,
                "cf_exit_ip": checked_exit_ip(data.get("ip"), expected_ip)}

    def close(self) -> None:
        if self._owns_api:
            self.api.close()
