"""IPPure CF risk response validation and signed gateway retries."""
import hashlib
import importlib.util
import unittest
from unittest.mock import Mock, patch

from app.ippure import (CF_GATEWAY_URL, CloudflareIPMismatch,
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
    def test_cloudflare_uses_chrome_tls_and_matches_exit_ip(self, make_request):
        make_request.return_value = FakeResponse(content=b"encrypted summary")
        api = Mock()
        api.post_binary.return_value = FakeResponse(
            {"risk_score": 84, "ip": "203.0.113.5"})

        result = CloudflareRiskClient(api=api).check(
            "http://127.0.0.1:7890", "203.0.113.5")

        self.assertEqual(result["cf_score"], 84)
        self.assertEqual(result["cf_method"], "chrome-tls")
        make_request.assert_called_once_with(
            "https://cf.999831.xyz/api/cf-summary",
            proxy="http://127.0.0.1:7890", timeout=10,
            trust_env=False, impersonate="chrome",
            headers={"Referer": "https://cf.999831.xyz/page/test-page"})
        api.post_binary.assert_called_once_with(CF_GATEWAY_URL, b"encrypted summary")

    @patch("app.ippure.curl_requests.get")
    def test_result_for_another_ip_is_rejected(self, make_request):
        make_request.return_value = FakeResponse(content=b"encrypted summary")
        api = Mock()
        api.post_binary.return_value = FakeResponse(
            {"risk_score": 84, "ip": "203.0.113.6"})

        with self.assertRaises(CloudflareIPMismatch):
            CloudflareRiskClient(api=api).check(
                "http://127.0.0.1:7890", "203.0.113.5")

    def test_secure_gateway_retries_after_receiving_handshake_key(self):
        http = Mock()
        http.post.side_effect = [
            FakeResponse(headers={"x-k": "test-key", "x-t": "1796915909546"}),
            FakeResponse({"risk_score": 84}),
        ]
        api = IppureSecureAPI(client=http)
        with patch("app.ippure._encrypt_gateway_body", return_value=b"sealed"):
            response = api.post_binary(CF_GATEWAY_URL, b"binary payload")

        self.assertEqual(response.json()["risk_score"], 84)
        self.assertEqual(http.post.call_count, 2)
        self.assertEqual(http.post.call_args_list[0].kwargs["content"], b"binary payload")
        self.assertEqual(http.post.call_args_list[1].kwargs["content"], b"sealed")
        self.assertEqual(http.post.call_args_list[1].kwargs["headers"]["x-k"], "test-key")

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
