"""IPPure CF risk response validation and signed gateway retries."""
import hashlib
import importlib.util
import unittest
from unittest.mock import Mock, patch

from app.ippure import (CF_GATEWAY_URL, CF_SCORE_METHOD, CloudflareIPMismatch,
                        CloudflareRiskClient, IppureSecureAPI,
                        _encrypt_gateway_body)


class FakeResponse:
    def __init__(self, data=None, headers=None, content=b"payload"):
        self._data = data or {}
        self.headers = headers or {}
        self.content = content

    def raise_for_status(self):
        return None

    def json(self):
        return self._data


class IppureTests(unittest.TestCase):
    @patch("app.ippure.curl_requests.get")
    def test_cloudflare_score_is_accepted_for_matching_exit_ip(self, make_client):
        make_client.return_value = FakeResponse(content=b"encrypted summary")
        api = Mock()
        api.post_binary.return_value = FakeResponse(
            {"risk_score": 84, "ip": "203.0.113.5"})
        client = CloudflareRiskClient(api=api)

        result = client.check("http://127.0.0.1:7890", "203.0.113.5")

        self.assertEqual(result, {"cf_measured": True, "cf_score": 84,
                                  "cf_method": CF_SCORE_METHOD,
                                  "cf_exit_ip": "203.0.113.5"})
        make_client.assert_called_once()
        self.assertEqual(make_client.call_args.args, ("https://cf.999831.xyz/api/cf-summary",))
        options = dict(make_client.call_args.kwargs)
        headers = options.pop("headers")
        self.assertEqual(options, {"proxy": "http://127.0.0.1:7890", "timeout": 10,
                                   "impersonate": "chrome"})
        self.assertEqual(headers["Referer"], "https://cf.999831.xyz/page/test-page")
        api.post_binary.assert_called_once_with(CF_GATEWAY_URL, b"encrypted summary")

    @patch("app.ippure.curl_requests.get")
    def test_cloudflare_result_for_another_ip_is_rejected(self, make_client):
        make_client.return_value = FakeResponse(content=b"encrypted summary")
        api = Mock()
        api.post_binary.return_value = FakeResponse(
            {"risk_score": 84, "ip": "203.0.113.6"})

        with self.assertRaises(CloudflareIPMismatch):
            CloudflareRiskClient(api=api).check(
                "http://127.0.0.1:7890", "203.0.113.5")

    @patch("app.ippure.curl_requests.get")
    def test_secure_gateway_retries_after_receiving_handshake_key(self, fetch):
        fetch.return_value = FakeResponse(content=b"binary payload")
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
        self.assertNotIn("x-k", summary)
        self.assertEqual(first["content"], b"binary payload")
        self.assertNotIn("x-k", first["headers"])
        self.assertEqual(second["content"], b"sealed")
        self.assertEqual(second["headers"]["x-k"], "test-key")
        self.assertIn("x-t", second["headers"])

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
