import base64
import copy
import json
import os
import tempfile
import unittest
from contextlib import ExitStack, closing
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, unquote, urlsplit

import yaml
from fastapi.testclient import TestClient

from app import notify, pipeline, runtime, web
from app.config import Config, DEFAULTS
from app.node_links import parse_link
from app.schedule import now_cst
from app.score_cache import ScoreCache
from app.v2rayn import export_subscription, share_link


def node(protocol="vless", **options):
    return dict({"name": "🇯🇵 日本 / 测试 #1", "type": protocol,
                 "server": "2001:db8::1", "port": 443,
                 "uuid": "e1fca2c2-2c04-45fa-bcc8-e34980dd4934",
                 "password": "密@码:/?#%", "cipher": "aes-128-gcm"}, **options)


class ExportTests(unittest.TestCase):
    def test_ipquery_zero_preserved_in_subscription_and_group(self):
        from app.output_names import subscription_document
        name = "Q0% 🇰🇷 韩国 特殊 15.164.235.124"
        doc = {"proxies": [node("trojan", name=name)],
               "proxy-groups": [{"name": "选择", "proxies": [name]}]}
        published = subscription_document(doc, True)
        expected = "Q0% 🇰🇷 韩国01 15.164.235.124"
        self.assertEqual(published["proxies"][0]["name"], expected)
        self.assertEqual(published["proxy-groups"][0]["proxies"], [expected])
        self.assertEqual(unquote(urlsplit(share_link(published["proxies"][0])).fragment), expected)

    def test_published_subscription_round_trip(self):
        from app.fetcher import parse_subscription_body
        from app.merge import merge_proxies
        from app.mihomo_yaml import dump_mihomo
        from app.node_links import import_source

        links = [
            "hy2://p@edge.invalid?mport=443&insecure=0&pinSHA256=" + "ab" * 32 + "#US-one",
            "hy2://p@edge.invalid?mport=1000-2000#US-range",
            "hy2://p@edge.invalid:443?mport=1000-2000,3000,4000-5000#US-many",
            "vless://e1fca2c2-2c04-45fa-bcc8-e34980dd4934@edge.invalid:443"
            "?security=tls&type=httpupgrade&host=cdn.invalid&path=%2Fup&allowInsecure=0#US-up",
            "ss://YWVzLTEyOC1nY206cA@edge.invalid:443/?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dcdn.invalid#US-obfs",
            "ss://YWVzLTEyOC1nY206cA@edge.invalid:443/?plugin=v2ray-plugin%3Btls%3Bhost%3Dcdn.invalid"
            "%3Bpath%3D%2Fws%3Fa%3D1%2Bb#US-plugin",
        ]
        stored, counts = import_source("\n".join(links))
        self.assertEqual(counts, {"imported_nodes": len(links), "skipped_entries": 0})
        parsed = parse_subscription_body(stored.encode())
        merged, _ = merge_proxies([("fixture", parsed)], included_countries={"US"})
        self.assertEqual(len(merged), len(links))
        self.assertEqual(merged[1]["ports"], "1000-2000")
        self.assertEqual(merged[4]["plugin-opts"], {"mode": "tls", "host": "cdn.invalid"})
        self.assertEqual(merged[5]["plugin-opts"], {
            "mode": "websocket", "tls": True, "host": "cdn.invalid", "path": "/ws?a=1+b"})
        published = yaml.safe_load(dump_mihomo({"proxies": merged}))
        encoded, count, skipped = export_subscription(published)
        self.assertEqual((count, skipped), (len(links), {}))
        self.assertEqual(parse_subscription_body(encoded.encode()), merged)

    def test_unrepresentable_options_are_skipped(self):
        nodes = [
            node("hysteria2", ports="9" * 5000),
            node("hysteria2", ports="443", **{"port-range": "1000-2000"}),
            node("hysteria2", ports="443", **{"hop-interval": 30}),
            node("ss", plugin="obfs", **{"plugin-opts": {"mode": "tls", "host": "a;tls"}}),
            node("ss", plugin="v2ray-plugin", **{"plugin-opts": {"skip-cert-verify": True}}),
            node("ss", plugin="v2ray-plugin", **{"plugin-opts": {"tls": "false"}}),
            node(network="ws", **{"ws-opts": {"v2ray-http-upgrade": "false"}}),
        ]
        encoded, count, skipped = export_subscription({"proxies": nodes})
        self.assertEqual((encoded, count, sum(skipped.values())), ("", 0, len(nodes)))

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

    def test_benign_options_smux_disabled_httpupgrade_and_hysteria2_mport(self):
        # Benign client options and disabled smux must export normally.
        benign = node(
            "vless",
            tls=True,
            servername="sni.example",
            smux={"enabled": False},
            tfo=True,
            **{"packet-encoding": "xudp", "ip-version": "ipv4-prefer"},
        )
        restored = parse_link(share_link(benign))
        self.assertEqual(restored["uuid"], benign["uuid"])
        self.assertEqual(restored["servername"], "sni.example")

        # Enabled smux is still skipped as unsupported options.
        for enabled_smux in (True, {"enabled": True}):
            with self.subTest(smux=enabled_smux):
                _, count, skipped = export_subscription({"proxies": [node(smux=enabled_smux)]})
                self.assertEqual((count, skipped), (0, {"options": 1}))

        # ws-opts with v2ray-http-upgrade: True exports as type=httpupgrade and round-trips.
        upgrade = node(
            "vless",
            tls=True,
            network="ws",
            servername="up.example",
            **{"ws-opts": {"path": "/up", "headers": {"Host": "cdn.example"}, "v2ray-http-upgrade": True}},
        )
        link = share_link(upgrade)
        self.assertIn("type=httpupgrade", link)
        self.assertEqual(parse_link(link)["ws-opts"], upgrade["ws-opts"])

        # ws-opts with v2ray-http-upgrade: False exports as plain ws.
        plain_ws = node(
            "trojan",
            network="ws",
            sni="ws.example",
            **{"ws-opts": {"path": "/ws", "headers": {"Host": "cdn.example"}, "v2ray-http-upgrade": False}},
        )
        ws_link = share_link(plain_ws)
        self.assertIn("type=ws", ws_link)
        self.assertNotIn("v2ray-http-upgrade", parse_link(ws_link)["ws-opts"])

        # Hysteria2 exports port-range and ports as mport, with or without explicit port.
        hy2_range = node("hysteria2", sni="hy2.example", **{"port-range": "20000-50000"})
        hy2_range_link = share_link(hy2_range)
        self.assertEqual(parse_qs(urlsplit(hy2_range_link).query)["mport"], ["20000-50000"])
        self.assertEqual(parse_link(hy2_range_link)["ports"], "20000-50000")

        hy2_multi = node("hysteria2", sni="hy2.example", ports="20000-30000,40000-50000")
        hy2_multi_link = share_link(hy2_multi)
        self.assertEqual(parse_qs(urlsplit(hy2_multi_link).query)["mport"], ["20000-30000,40000-50000"])
        self.assertEqual(parse_link(hy2_multi_link)["ports"], "20000-30000,40000-50000")

        hy2_no_port = node("hysteria2", sni="hy2.example", **{"port-range": "20000-50000"})
        hy2_no_port.pop("port")
        hy2_no_port_link = share_link(hy2_no_port)
        restored_no_port = parse_link(hy2_no_port_link)
        self.assertNotIn("port", restored_no_port)
        self.assertEqual(restored_no_port["ports"], "20000-50000")

        # Non-hysteria2 nodes with ports or port-range are still skipped.
        _, count, skipped = export_subscription({
            "proxies": [node("vless", ports="20000-30000"), node("trojan", **{"port-range": "20000-30000"})]
        })
        self.assertEqual((count, skipped), (0, {"options": 2}))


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

    def cache_expired_scores(self, scores):
        with patch("app.score_cache.now_cst", return_value=now_cst() - timedelta(days=2)), \
                closing(ScoreCache(self.root)) as cache:
            for ip, score in scores.items():
                cache._write(ip, "score", {"score": score})

    def test_download_uses_current_publication(self):
        self.publish([node(), node(name="fronted", **{"dialer-proxy": "front"})])
        response = self.client.get(self.path)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertTrue(response.headers["content-type"].startswith("text/plain"))
        self.assertEqual(response.headers["x-subscription-nodes"], "1")
        self.assertEqual(response.headers["x-subscription-skipped"], "1")
        self.assertEqual(base64.b64decode(response.content).decode(), share_link(node(name="?% 🇯🇵 日本01 ❓")))
        self.cache_expired_scores({"192.0.2.1": 3})
        self.publish([node(name="3% 🇹🇼 台湾 ⚠️ 频道 192.0.2.1")])
        self.assertEqual(base64.b64decode(self.client.get(self.path).content).decode(),
                         share_link(node(name="3% 🇹🇼 台湾01 ⚠️ 192.0.2.1")))

    def test_client_names_preserve_chain_and_group_references(self):
        front = "0% 【本轮前置-1】 🇺🇸 美国 RackNerd · VLESS Reality 192.0.2.1"
        back = "2% 🇺🇸 美国 静态31 192.0.2.2"
        other = "3% 🇯🇵 日本 🔄 @channel 2001:db8::1"
        self.cache_expired_scores({"192.0.2.1": 0, "192.0.2.2": 2, "2001:db8::1": 3, "192.0.2.3": 4})
        nodes = [node(name=front), node(name=back, port=444, **{"dialer-proxy": front}), node(name=other, port=445),
                 node(name="4% 🇺🇸 美国 静态32 192.0.2.3", port=446, **{"dialer-proxy": front})]
        group = {"name": "🎯 纯净优选", "type": "select", "proxies": [other, back, "DIRECT"]}
        path = self.publish(nodes)
        original = yaml.safe_dump({"proxies": nodes, "proxy-groups": [group]}, allow_unicode=True)
        path.write_text(original, encoding="utf-8")
        doc = yaml.safe_load(self.client.get(self.path.replace(".txt", ".yaml")).content)
        names = [p["name"] for p in doc["proxies"]]
        self.assertEqual(names, ["0% 🇺🇸 美国01 🚪×2 192.0.2.1", "2% 🇺🇸 美国02 192.0.2.2",
                                 "3% 🇯🇵 日本01 🔄 2001:db8::1", "4% 🇺🇸 美国03 192.0.2.3"])
        self.assertEqual(doc["proxies"][1]["dialer-proxy"], names[0])
        self.assertEqual(doc["proxies"][3]["dialer-proxy"], names[0])
        self.assertEqual(doc["proxy-groups"][0]["proxies"], [names[2], names[1], "DIRECT"])
        self.assertEqual(path.read_text(encoding="utf-8"), original)
        self.cfg.data["purity_enabled"] = False
        hidden = yaml.safe_load(self.client.get(self.path.replace(".txt", ".yaml")).content)
        self.assertEqual(hidden["proxies"][1]["name"], "🇺🇸 美国02 192.0.2.2")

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

if __name__ == "__main__":
    unittest.main()
