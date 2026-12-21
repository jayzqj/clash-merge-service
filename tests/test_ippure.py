"""IPPure CF risk response validation and signed gateway retries."""
import hashlib
import importlib.util
import unittest
from unittest.mock import Mock, patch

import httpx

from app.config import Config
from app.ippure import (CF_GATEWAY_URL, CF_SCORE_METHOD, CHROME_HEADERS, INFO_HEADERS, CloudflareIPMismatch,
                        CloudflareRiskClient, IppureSecureAPI,
                        _encrypt_gateway_body)
from app.purity import MihomoChecker
from app.purity_diagnostics import ScoreRequestError


class FakeResponse:
    def __init__(self, data=None, headers=None, content=b"payload"):
        self.status_code = 200
        self.text = content.decode()
        self._data = data or {}
        self.headers = headers or {}
        self.content = content

    def raise_for_status(self):
        return None

    def json(self):
        return self._data


class IppureTests(unittest.TestCase):
    @patch("app.ippure.curl_requests.Session")
    def test_cloudflare_score_is_accepted_for_matching_exit_ip(self, make_client):
        fetch = make_client.return_value.__enter__.return_value.get
        fetch.return_value = FakeResponse(content=b"encrypted summary")
        api = Mock()
        api.post_binary.return_value = FakeResponse(
            {"risk_score": 84, "ip": "203.0.113.5"})
        client = CloudflareRiskClient(api=api)

        result = client.check("http://127.0.0.1:7890", "203.0.113.5")

        self.assertEqual(result, {"cf_measured": True, "cf_score": 84,
                                  "cf_method": CF_SCORE_METHOD,
                                  "cf_exit_ip": "203.0.113.5"})
        make_client.assert_called_once()
        fetch.assert_called_once_with("https://cf.999831.xyz/api/cf-summary")
        options = dict(make_client.call_args.kwargs)
        headers = options.pop("headers")
        self.assertEqual(options, {"proxy": "http://127.0.0.1:7890", "timeout": 10,
                                   "impersonate": "chrome", "allow_redirects": False,
                                   "default_headers": False, "trust_env": False})
        self.assertEqual(headers, {**CHROME_HEADERS, "Referer": "https://cf.999831.xyz/page/test-page"})
        api.post_binary.assert_called_once_with(CF_GATEWAY_URL, b"encrypted summary")

    @patch("app.ippure.curl_requests.Session")
    def test_cloudflare_result_for_another_ip_is_rejected(self, make_client):
        make_client.return_value.__enter__.return_value.get.return_value = FakeResponse(content=b"encrypted summary")
        api = Mock()
        api.post_binary.return_value = FakeResponse(
            {"risk_score": 84, "ip": "203.0.113.6"})

        with self.assertRaises(ScoreRequestError) as caught:
            CloudflareRiskClient(api=api).check(
                "http://127.0.0.1:7890", "203.0.113.5")
        self.assertIsInstance(caught.exception.__cause__, CloudflareIPMismatch)
        self.assertEqual(caught.exception.detail["stage"], "核对 CF 出口")

    @patch("app.ippure.curl_requests.Session")
    def test_secure_gateway_retries_after_receiving_handshake_key(self, fetch):
        fetch.return_value.__enter__.return_value.get.return_value = FakeResponse(content=b"binary payload")
        http = Mock()
        http.post.side_effect = [
            FakeResponse(headers={"x-k": "test-key", "x-t": "1796915909546"}),
            FakeResponse({"risk_score": 84, "ip": "203.0.113.5"}),
        ]
        api = IppureSecureAPI(client=http)
        with patch("app.ippure._encrypt_gateway_body", return_value=b"sealed"):
            result = CloudflareRiskClient(api=api).check("http://127.0.0.1:7890", "203.0.113.5")

        self.assertEqual(result["cf_score"], 84)
        self.assertEqual(http.post.call_count, 2)
        first = http.post.call_args_list[0].kwargs
        second = http.post.call_args_list[1].kwargs
        summary = fetch.call_args.kwargs["headers"]
        self.assertIn("Windows NT 10.0", summary["User-Agent"])
        self.assertEqual(summary["Accept-Language"], "zh-CN,zh;q=0.9")
        self.assertEqual(summary["Sec-CH-UA-Platform"], '"Windows"')
        version = summary["User-Agent"].split("Chrome/")[1].split(".")[0]
        self.assertIn(f'"Google Chrome";v="{version}"', summary["Sec-CH-UA"])
        for request in (first, second):
            for key in ("User-Agent", "Accept", "Accept-Language", "Sec-CH-UA",
                        "Sec-CH-UA-Platform", "Sec-CH-UA-Mobile"):
                self.assertEqual(request["headers"][key], summary[key])
            self.assertEqual(request["headers"]["Content-Type"], "application/octet-stream")
            self.assertEqual(request["headers"]["Origin"], "https://ippure.com")
            self.assertEqual(request["headers"]["Referer"], "https://ippure.com/")
        self.assertNotIn("x-k", summary)
        self.assertEqual(first["content"], b"binary payload")
        self.assertNotIn("x-k", first["headers"])
        self.assertEqual(second["content"], b"sealed")
        self.assertEqual(second["headers"]["x-k"], "test-key")
        self.assertIn("x-t", second["headers"])

    @unittest.skip("Cloudflare gateway check retired from MihomoChecker main flow in Stage 1")
    @patch("app.ippure.curl_requests.Session")
    def test_gateway_limit_is_shared_across_nodes_and_preserves_response(self, make_client):
        make_client.return_value.__enter__.return_value.get.return_value = FakeResponse()
        http = Mock()
        http.post.return_value = httpx.Response(429, request=httpx.Request("POST", CF_GATEWAY_URL),
                                               headers={"Retry-After": "75", "x-k": "test"}, text="slow down")
        checker = MihomoChecker(Config())
        checker.cfg.data["cloudflare_ig_enabled"] = False
        checker.cf_client = CloudflareRiskClient(api=IppureSecureAPI(client=http))
        checker._select = Mock()
        result = checker.check_cloudflare({"name": "JP"}, "192.0.2.1")
        failure, = result["cf_score_failures"]
        self.assertEqual((failure["global_seconds"], failure["status"], failure["response"]), (75, 429, "slow down"))
        self.assertEqual(failure["stage"], "CF 网关解析（服务器直连）")
        blocked = checker.check_cloudflare({"name": "US"}, "192.0.2.2")
        self.assertEqual(blocked["cf_score_cooldown"]["reason"], "评分服务全局冷却")
        http.post.assert_called_once()

    @patch("app.purity.curl_requests.Session")
    def test_info_uses_selected_proxy_and_limits_redirects_to_official_origin(self, make_client):
        checker = MihomoChecker(Config(data={"purity_info_url": "https://my.123169.xyz/v1/info"}))
        url = "https://my.ippure.com/v1/info"
        self.assertEqual(checker.info_url, url)
        custom = "https://fixture.invalid/info"
        self.assertEqual(MihomoChecker(Config(data={"purity_info_url": custom})).info_url, custom)
        fetch = make_client.return_value.__enter__.return_value.get
        fetch.side_effect = [Mock(is_redirect=True, url=url, headers={"location": "/next"}),
                             Mock(is_redirect=True, url=url, headers={"location": custom})]
        checker._info_once(10)
        self.assertEqual([call.args[0] for call in fetch.call_args_list], [url, "https://my.ippure.com/next"])
        options = make_client.call_args.kwargs
        self.assertEqual(options["proxy"], f"http://127.0.0.1:{checker.mixed_port}")
        self.assertFalse(options["trust_env"])
        self.assertFalse(options["allow_redirects"])
        self.assertEqual(options["headers"], INFO_HEADERS)
        self.assertIn("image/jxl", INFO_HEADERS["Accept"])
        self.assertNotIn("Referer", INFO_HEADERS)
        self.assertNotIn("Origin", INFO_HEADERS)
        self.assertEqual(set(CHROME_HEADERS), {"User-Agent", "Accept", "Accept-Language",
                                               "Sec-CH-UA", "Sec-CH-UA-Platform", "Sec-CH-UA-Mobile"})

    @unittest.skipUnless(importlib.util.find_spec("cryptography"),
                         "cryptography dependency is not installed")
    def test_gateway_body_uses_sha256_derived_aes_cbc(self):
        from cryptography.hazmat.primitives import padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        body, token = b"IPPure binary summary", "1796915909546-deadbeef"
        encrypted = _encrypt_gateway_body(body, token)
        decryptor = Cipher(
            algorithms.AES(hashlib.sha256(token.encode()).digest()),
            modes.CBC(encrypted[:16]),
        ).decryptor()
        padded = decryptor.update(encrypted[16:]) + decryptor.finalize()
        unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
        self.assertEqual(unpadder.update(padded) + unpadder.finalize(), body)


if __name__ == "__main__":
    unittest.main()
