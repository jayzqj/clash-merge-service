import base64
import copy
import json
import os
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, unquote, urlsplit

import yaml
from fastapi.testclient import TestClient

from app import notify, pipeline, runtime, web
from app.config import Config, DEFAULTS
from app.node_links import parse_link
from app.v2rayn import export_subscription, share_link


def node(protocol="vless", **options):
    return dict({"name": "🇯🇵 日本 / 测试 #1", "type": protocol,
                 "server": "2001:db8::1", "port": 443,
                 "uuid": "e1fca2c2-2c04-45fa-bcc8-e34980dd4934",
                 "password": "密@码:/?#%", "cipher": "aes-128-gcm"}, **options)


class ExportTests(unittest.TestCase):
    def test_share_link_round_trips(self):
        cases = [
            (node(tls=True, flow="xtls-rprx-vision", servername="sni.example",
                  **{"reality-opts": {"public-key": "public-key", "short-id": "abcd"},
                     "client-fingerprint": "chrome", "skip-cert-verify": False}),
             ["uuid", "tls", "flow", "servername", "reality-opts", "client-fingerprint", "skip-cert-verify"]),
            (node("trojan", network="ws", sni="tls.example", alpn=["h2", "http/1.1"],
                  **{"ws-opts": {"path": "/路?ed=2048&token=a+b", "headers": {"Host": "cdn.example"}},
                     "skip-cert-verify": True}), ["password", "sni", "alpn", "ws-opts", "skip-cert-verify"]),
            (node(network="grpc", **{"grpc-opts": {"grpc-service-name": "service/a b"}}), ["grpc-opts"]),
            (node("ss"), ["cipher", "password"]),
            (node("ss", cipher="2022-blake3-aes-128-gcm"), ["cipher", "password"]),
            (node("hysteria2", sni="tls.example", obfs="salamander", fingerprint="ab" * 32,
                  **{"obfs-password": "混淆 +/?", "skip-cert-verify": False}),
             ["password", "sni", "obfs", "obfs-password", "fingerprint", "skip-cert-verify"]),
            (node("tuic", **{"skip-cert-verify": True}), ["uuid", "password", "skip-cert-verify"]),
            (node("anytls", **{"skip-cert-verify": True}), ["password", "skip-cert-verify"]),
        ]
        for original, keys in cases:
            with self.subTest(protocol=original["type"], network=original.get("network")):
                restored = parse_link(share_link(original))
                for key in ["name", "server", "port", *keys]:
                    self.assertEqual(restored[key], original[key], key)

    def test_vmess_json_preserves_tls_and_grpc(self):
        original = node("vmess", tls=True, network="grpc", alterId=0,
                        **{"grpc-opts": {"grpc-service-name": "service/测试"}, "alpn": ["h2"],
                           "skip-cert-verify": True, "client-fingerprint": "firefox", "servername": "tls.example"})
        decoded = json.loads(base64.b64decode(share_link(original).split("://")[1]))
        self.assertEqual(decoded["ps"], original["name"])
        self.assertEqual(decoded["path"], "service/测试")
        self.assertEqual(decoded["net"], "grpc")
        self.assertEqual((decoded["tls"], decoded["sni"], decoded["alpn"], decoded["fp"], decoded["insecure"]),
                         ("tls", "tls.example", "h2", "firefox", "1"))

    def test_socks_credentials_and_tuic_congestion(self):
        original = node("socks5", username="用户")
        uri = urlsplit(share_link(original))
        self.assertEqual(uri.scheme, "socks")
        self.assertEqual(uri.hostname, original["server"])
        self.assertEqual(base64.b64decode(unquote(uri.username)).decode(), "用户:" + original["password"])
        uri = urlsplit(share_link(node("tuic", **{"congestion-controller": "bbr"})))
        self.assertEqual(parse_qs(uri.query)["congestion_control"], ["bbr"])

    def test_skips_chain_unsupported_options_and_malformed_nodes(self):
        nodes = [node(), node(**{"dialer-proxy": "tested-front"}), node("snell"),
                 node(network="h2"), node("ss", plugin="obfs"),
                 node(network="ws", **{"ws-opts": {"max-early-data": 2048}}),
                 node("trojan", fingerprint="ab" * 32), node(port=0), None]
        before = copy.deepcopy(nodes)
        encoded, count, skipped = export_subscription({"proxies": nodes})
        self.assertEqual(base64.b64decode(encoded).decode(), share_link(nodes[0]))
        self.assertEqual(count, 1)
        self.assertEqual(sum(skipped.values()), 8)
        self.assertEqual(skipped["chain"], 1)
        self.assertEqual(nodes, before)
        self.assertEqual(export_subscription({"proxies": []}), ("", 0, {}))


class SubscriptionTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.token = "test-subscription-token-0123456789abcdef"
        self.stack.enter_context(patch.dict(os.environ, {
            "CLASH_MERGE_DESKTOP": "0", "CLASH_MERGE_SUB_TOKEN": self.token,
            "CLASH_MERGE_PUBLIC_BASE": "https://sub.example.org"}))
        self.cfg = Config(data=copy.deepcopy(DEFAULTS), path=self.root / "config.json")
        self.stack.enter_context(patch.object(web, "CFG", self.cfg))
        self.stack.enter_context(patch.object(web, "STATE", pipeline.ServiceState()))
        self.stack.enter_context(patch.object(web, "_admin_password", "preview"))
        self.client = TestClient(web.app)
        self.addCleanup(self.client.close)
        self.path = f"/subscription/{self.token}/jay_filtered.txt"

    def publish(self, nodes):
        path = Path(self.cfg.output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump({"proxies": nodes}, allow_unicode=True), encoding="utf-8")
        return path

    def test_download_uses_current_publication(self):
        self.publish([node(), node(**{"dialer-proxy": "front"})])
        response = self.client.get(self.path)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertTrue(response.headers["content-type"].startswith("text/plain"))
        self.assertEqual(response.headers["x-subscription-nodes"], "1")
        self.assertEqual(response.headers["x-subscription-skipped"], "1")
        self.assertEqual(base64.b64decode(response.content).decode(), share_link(node()))
        self.publish([node(name="updated")])
        self.assertIn("#updated", base64.b64decode(self.client.get(self.path).content).decode())

    def test_token_missing_file_and_path_confinement(self):
        self.assertEqual(self.client.get(self.path).status_code, 404)
        self.publish([node()])
        for token in ("bad", self.token.upper(), self.token + "x", "中文"):
            self.assertEqual(self.client.get(f"/subscription/{token}/jay_filtered.txt").status_code, 404)
        with patch.dict(os.environ, {"CLASH_MERGE_SUB_TOKEN": ""}):
            self.assertEqual(self.client.get(self.path).status_code, 404)
        self.assertEqual(self.client.get("/jay_filtered.txt").status_code, 404)
        self.cfg.data["output_path"] = str(self.root / "secret.yaml")
        self.assertEqual(self.client.get(self.path).status_code, 404)

    def test_empty_incompatible_and_corrupt_outputs(self):
        path = self.publish([node("snell")])
        self.assertEqual(self.client.get(self.path).status_code, 422)
        path.write_text("proxies: [secret: !!!", encoding="utf-8")
        response = self.client.get(self.path)
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("secret", response.text)
        self.publish([])
        response = self.client.get(self.path)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, b"")

    def test_urls_in_config_and_notification(self):
        self.client.auth = (web.ADMIN_USER, "preview")
        view = self.client.get("/api/config").json()
        url = "https://sub.example.org" + self.path
        self.assertEqual(view["v2rayn_subscription_url"], url)
        self.assertTrue(view["subscription_url"].endswith(".yaml"))
        message = notify.success_text(view)
        self.assertIn(url, message)
        self.assertIn(view["subscription_url"], message)
        with patch.dict(os.environ, {"CLASH_MERGE_PUBLIC_BASE": ""}):
            self.assertEqual(runtime.subscription_url("v2rayn"), "")

    def test_desktop_url_and_download_without_admin_session(self):
        with patch.dict(os.environ, {"CLASH_MERGE_DESKTOP": "1", "PORT": "18080"}):
            self.cfg.data["output_path"] = str(self.root / "jay_filtered.yaml")
            self.publish([node()])
            url = "http://127.0.0.1:18080" + self.path
            self.assertEqual(runtime.subscription_url("v2rayn"), url)
            self.assertEqual(self.client.get(url).status_code, 200)


if __name__ == "__main__":
    unittest.main()
