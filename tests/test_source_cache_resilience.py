"""Tests for subscription UA negotiation, per-source min-node overrides,
source Last-Known-Good snapshot cache, and remote rule/base cache resilience."""
import asyncio
import hashlib
import json
import os
import ssl
import tempfile
import time
import unittest
from pathlib import Path

import httpx

from app import converter, fetcher
from app.config import Config
from app.converter import IniData, convert, fetch_base
from app.fetcher import (
    FALLBACK_SUBSCRIPTION_UAS,
    PRIMARY_SUBSCRIPTION_UA,
    FetchError,
    fetch_subscription,
    fetch_text_cached,
    make_client,
)


def nodes_yaml(count: int, prefix: str = "node") -> bytes:
    lines = ["proxies:"]
    lines += [
        f"- {{name: {prefix}-{i}, type: http, server: 1.2.3.4, port: {1000 + i}}}"
        for i in range(count)
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def mock_client(handler, *, cache_root: Path | None = None,
                source_ttl: float = 48.0, rule_ttl: float = 168.0,
                max_bytes: int | None = None, ssrf_check: bool = False) -> httpx.AsyncClient:
    client = fetcher._client(10, transport=httpx.MockTransport(handler))
    client.merge_route = "direct"
    client.merge_routes = {}
    client.merge_direct_fallback = False
    client.merge_cache_root = cache_root
    client.merge_source_cache_ttl_hours = source_ttl
    client.merge_rule_cache_ttl_hours = rule_ttl
    client.merge_cache_fallbacks = []
    client.merge_ua_fallbacks = set()
    client.merge_ssrf_check = ssrf_check
    if max_bytes is not None:
        client.merge_max_bytes = max_bytes
    return client


class MakeClientContractTests(unittest.TestCase):
    def test_make_client_mounts_cache_attributes_from_cfg(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config(path=Path(tmp) / "config.json")
            cfg.data["source_cache_ttl_hours"] = 24
            cfg.data["rule_cache_ttl_hours"] = 72
            client = make_client(5, cfg=cfg)
            try:
                self.assertEqual(client.merge_cache_root, Path(tmp) / "data")
                self.assertEqual(client.merge_source_cache_ttl_hours, 24.0)
                self.assertEqual(client.merge_rule_cache_ttl_hours, 72.0)
                self.assertEqual(client.merge_cache_fallbacks, [])
                self.assertEqual(client.merge_ua_fallbacks, set())
            finally:
                asyncio.run(client.aclose())


class UaNegotiationTests(unittest.IsolatedAsyncioTestCase):
    async def test_primary_ua_header_and_403_fallback(self):
        seen_uas: list[str] = []
        url = "https://panel.example/sub?token=ua-403-secret"

        def handler(request: httpx.Request) -> httpx.Response:
            ua = request.headers.get("user-agent", "")
            seen_uas.append(ua)
            if ua == PRIMARY_SUBSCRIPTION_UA:
                return httpx.Response(403, content=b"forbidden")
            if ua == FALLBACK_SUBSCRIPTION_UAS[0]:
                return httpx.Response(200, content=nodes_yaml(5, "fb403"))
            return httpx.Response(500)

        async with mock_client(handler) as client:
            nodes = await fetch_subscription(url, client)
            self.assertEqual(len(nodes), 5)
            self.assertEqual(seen_uas, [PRIMARY_SUBSCRIPTION_UA, FALLBACK_SUBSCRIPTION_UAS[0]])
            self.assertEqual(client.merge_routes[url], "direct")
            self.assertIn(url, client.merge_ua_fallbacks)

    async def test_zero_nodes_and_plain_error_and_too_few_nodes_trigger_ua_fallback(self):
        cases = [
            ("empty_proxies", b"proxies: []\n"),
            ("plain_error", b"Subscription source #3 could not be fetched"),
            ("too_few_nodes", nodes_yaml(2, "few")),
        ]
        for label, bad_body in cases:
            with self.subTest(case=label):
                seen_uas: list[str] = []
                url = f"https://panel.example/{label}?token=secret"

                def handler(request: httpx.Request, body=bad_body) -> httpx.Response:
                    ua = request.headers.get("user-agent", "")
                    seen_uas.append(ua)
                    if ua == PRIMARY_SUBSCRIPTION_UA:
                        return httpx.Response(200, content=body)
                    return httpx.Response(200, content=nodes_yaml(6, label))

                async with mock_client(handler) as client:
                    nodes = await fetch_subscription(url, client)
                    self.assertEqual(len(nodes), 6)
                    self.assertEqual(seen_uas, [PRIMARY_SUBSCRIPTION_UA, FALLBACK_SUBSCRIPTION_UAS[0]])
                    self.assertEqual(client.merge_routes[url], "direct")
                    self.assertIn(url, client.merge_ua_fallbacks)

    async def test_404_410_ssrf_and_size_limit_never_trigger_ua_fallback(self):
        scenarios = [
            ("http_404", lambda r: httpx.Response(404, content=b"not found"), None),
            ("http_410", lambda r: httpx.Response(410, content=b"gone"), None),
            ("ssrf_redirect", lambda r: httpx.Response(302, headers={"Location": "https://127.0.0.1/x"}), None),
            ("https_downgrade", lambda r: httpx.Response(302, headers={"Location": "http://panel.example/x"}), None),
            ("size_limit", lambda r: httpx.Response(200, content=b"x" * 2048), 512),
        ]
        for name, responder, limit in scenarios:
            with self.subTest(scenario=name):
                seen_uas: list[str] = []

                def handler(request: httpx.Request, fn=responder) -> httpx.Response:
                    seen_uas.append(request.headers.get("user-agent", ""))
                    return fn(request)

                async with mock_client(handler, max_bytes=limit) as client:
                    with self.assertRaises(FetchError):
                        await fetch_subscription(f"https://panel.example/{name}", client)
                self.assertEqual(seen_uas, [PRIMARY_SUBSCRIPTION_UA])


class MinNodesOverrideTests(unittest.IsolatedAsyncioTestCase):
    async def test_min_nodes_override_allows_small_dedicated_subscription(self):
        url = "https://isp.example/dedicated?token=isp-token"
        async with mock_client(lambda r: httpx.Response(200, content=nodes_yaml(2, "isp"))) as client:
            # Default minimum (5) rejects 2-node remote subscription.
            with self.assertRaises(FetchError) as caught:
                await fetch_subscription(url, client)
            self.assertIn("少于 5", caught.exception.reason)

            # min_nodes_override=2 accepts the 2-node subscription.
            nodes = await fetch_subscription(url, client, min_nodes_override=2)
            self.assertEqual(len(nodes), 2)
            self.assertEqual([n["name"] for n in nodes], ["isp-0", "isp-1"])

            # min_nodes_override=3 still rejects 2 nodes.
            with self.assertRaises(FetchError) as caught2:
                await fetch_subscription(url, client, min_nodes_override=3)
            self.assertIn("少于 3", caught2.exception.reason)


class SourceSnapshotCacheTests(unittest.IsolatedAsyncioTestCase):
    async def test_permanent_failure_blocks_snapshot_until_success(self):
        url = "https://sub.example/revoked"

        def handler(request):
            if status == 200:
                return httpx.Response(200, content=nodes_yaml(5))
            return httpx.Response(status)

        with tempfile.TemporaryDirectory() as tmp:
            async with mock_client(handler, cache_root=Path(tmp)) as client:
                for failure in (401, 403, 404, 410):
                    with self.subTest(status=failure):
                        status = 200
                        await fetch_subscription(url, client)
                        for status in (failure, 429):
                            with self.assertRaises(FetchError):
                                await fetch_subscription(url, client, allow_cache_fallback=True)
                        status = 200
                        live = await fetch_subscription(url, client)
                        status = 429
                        self.assertEqual(await fetch_subscription(url, client, allow_cache_fallback=True), live)

    async def test_invalid_snapshots_are_rejected(self):
        url = "https://sub.example/corrupt"
        with tempfile.TemporaryDirectory() as tmp:
            async with mock_client(lambda r: httpx.Response(429), cache_root=Path(tmp),
                                   max_bytes=1024) as client:
                path = fetcher._source_cache_path(client, url)
                path.parent.mkdir()
                node = dict(name="one", type="vless", server="example.org", port=443)
                now = time.time()
                for label, saved_at, entry in (
                    ("missing server", now, dict(name="one", type="vless", port=443)),
                    ("invalid port", now, dict(node, port=70000)),
                    ("future", now + 3600, node),
                    ("oversized", now, dict(node, name="a" * 1024)),
                ):
                    with self.subTest(case=label):
                        path.write_text(json.dumps(dict(saved_at=saved_at, nodes=[entry])), encoding="utf-8")
                        with self.assertRaises(FetchError):
                            await fetch_subscription(url, client, min_nodes_override=1, allow_cache_fallback=True)
                self.assertEqual(client.merge_cache_fallbacks, [])

    async def test_snapshot_redacts_url_and_token_and_falls_back_on_transient_errors(self):
        token = "super-secret-sub-token-999"
        url = f"https://sub.example/download?token={token}"
        url_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()

        with tempfile.TemporaryDirectory() as tmp:
            cache_root = Path(tmp) / "data"
            mode = {"state": "ok"}

            def handler(request: httpx.Request) -> httpx.Response:
                st = mode["state"]
                if st == "ok":
                    return httpx.Response(200, content=nodes_yaml(5, "live"))
                if st == "502":
                    return httpx.Response(502, content=b"bad gateway")
                if st == "522":
                    return httpx.Response(522, content=b"origin timeout")
                if st == "429":
                    return httpx.Response(429, content=b"rate limited")
                if st == "timeout":
                    raise httpx.ReadTimeout("timed out", request=request)
                raise AssertionError(f"unexpected state {st}")

            async with mock_client(handler, cache_root=cache_root) as client:
                live = await fetch_subscription(url, client, sub_id="sub-alpha")
                self.assertEqual(len(live), 5)

                cache_file = cache_root / "source-cache" / f"{url_hash}.json"
                self.assertTrue(cache_file.is_file())
                raw_disk = cache_file.read_text(encoding="utf-8")
                self.assertNotIn(url, raw_disk)
                self.assertNotIn(token, raw_disk)
                self.assertNotIn("sub.example", raw_disk)
                parsed = json.loads(raw_disk)
                self.assertIn("saved_at", parsed)
                self.assertEqual(len(parsed["nodes"]), 5)

                # Default allow_cache_fallback=False MUST NOT fall back on 502.
                mode["state"] = "502"
                with self.assertRaises(FetchError):
                    await fetch_subscription(url, client, sub_id="sub-alpha")

                # Transient failures with allow_cache_fallback=True use cached snapshot.
                for transient_state, sub_id, expected_label in (
                    ("502", "sub-alpha", "sub-alpha"),
                    ("522", None, url_hash[:8]),
                    ("429", "sub-beta", "sub-beta"),
                    ("timeout", "sub-gamma", "sub-gamma"),
                ):
                    with self.subTest(state=transient_state):
                        mode["state"] = transient_state
                        client.merge_cache_fallbacks.clear()
                        client.merge_routes.clear()
                        fallback_nodes = await fetch_subscription(
                            url, client, sub_id=sub_id, allow_cache_fallback=True
                        )
                        self.assertEqual([n["name"] for n in fallback_nodes], [n["name"] for n in live])
                        self.assertEqual(client.merge_routes[url], "cache-fallback")
                        self.assertEqual(client.merge_cache_fallbacks, [expected_label])
                        # Mutating returned nodes must not affect subsequent fallbacks.
                        fallback_nodes[0]["name"] = "mutated"

    async def test_cache_never_used_when_expired_or_404_or_ssrf_or_size_limit(self):
        url = "https://sub.example/strict?token=strict-secret"
        url_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()

        with tempfile.TemporaryDirectory() as tmp:
            cache_root = Path(tmp) / "data"
            mode = {"state": "ok"}

            def handler(request: httpx.Request) -> httpx.Response:
                st = mode["state"]
                if st == "ok":
                    return httpx.Response(200, content=nodes_yaml(5, "good"))
                if st == "404":
                    return httpx.Response(404, content=b"not found")
                if st == "401":
                    return httpx.Response(401, content=b"unauthorized")
                if st == "410":
                    return httpx.Response(410, content=b"gone")
                if st == "ssrf":
                    return httpx.Response(302, headers={"Location": "https://127.0.0.1:9090/configs"})
                if st == "downgrade":
                    return httpx.Response(302, headers={"Location": "http://sub.example/plain"})
                if st == "size":
                    return httpx.Response(200, content=b"z" * 4096)
                if st == "502":
                    return httpx.Response(502, content=b"bad gateway")
                raise AssertionError(st)

            async with mock_client(handler, cache_root=cache_root, max_bytes=1024) as client:
                self.assertEqual(len(await fetch_subscription(url, client)), 5)

                for forbidden in ("404", "401", "410", "ssrf", "downgrade", "size"):
                    with self.subTest(case=forbidden):
                        mode["state"] = forbidden
                        client.merge_cache_fallbacks.clear()
                        with self.assertRaises(FetchError):
                            await fetch_subscription(url, client, sub_id="s1", allow_cache_fallback=True)
                        self.assertEqual(client.merge_cache_fallbacks, [])

                # Cached snapshot with fewer nodes than requested min_nodes_override must be rejected.
                mode["state"] = "ok"
                await fetch_subscription(url, client)
                mode["state"] = "502"
                with self.assertRaises(FetchError):
                    await fetch_subscription(url, client, min_nodes_override=6, allow_cache_fallback=True)

                # Expired TTL must never fall back.
                cache_file = cache_root / "source-cache" / f"{url_hash}.json"
                data = json.loads(cache_file.read_text(encoding="utf-8"))
                data["saved_at"] = time.time() - (49 * 3600)
                cache_file.write_text(json.dumps(data), encoding="utf-8")
                with self.assertRaises(FetchError):
                    await fetch_subscription(url, client, sub_id="s1", allow_cache_fallback=True)


class RuleAndBaseCacheResilienceTests(unittest.IsolatedAsyncioTestCase):
    async def test_remote_ini_validation_on_write_and_read(self):
        url = "https://rules.example/config.ini"
        valid = "[custom]\nexclude_remarks=expired\n"
        options = dict(cache_kind="ini", allow_cache_fallback=True, validator=converter.parse_ini)

        def handler(request):
            return httpx.Response(429) if body is None else httpx.Response(200, text=body)

        with tempfile.TemporaryDirectory() as tmp:
            async with mock_client(handler, cache_root=Path(tmp)) as client:
                body = valid
                await fetch_text_cached(url, client, **options)
                for body in ("", "<html>unauthorized</html>", "[custom]\nunknown=value"):
                    with self.subTest(body=body), self.assertRaises(FetchError):
                        await fetch_text_cached(url, client, **options)
                body = None
                self.assertEqual(await fetch_text_cached(url, client, **options), (valid, True))
                path = fetcher.rule_cache_path(client, "ini", url)
                path.write_text("<html>unauthorized</html>", encoding="utf-8")
                with self.assertRaises(FetchError):
                    await fetch_text_cached(url, client, **options)

    async def test_certificate_failure_blocks_all_caches(self):
        url = "https://sub.example/sub"
        ini_url = "https://rules.example/config.ini"
        ini = IniData(base_url="https://rules.example/base.yaml")
        bodies = {url: nodes_yaml(5), ini_url: b"enable_rule_generator=false", ini.base_url: b"mode: rule"}
        attempts = []

        def handler(request):
            if fail:
                attempts.append(str(request.url))
                raise httpx.ConnectError("TLS", request=request) from ssl.SSLCertVerificationError()
            return httpx.Response(200, content=bodies[str(request.url)])

        with tempfile.TemporaryDirectory() as tmp:
            async with mock_client(handler, cache_root=Path(tmp)) as client:
                fail = False
                await fetch_subscription(url, client)
                await fetch_text_cached(ini_url, client, cache_kind="ini")
                await fetch_base(client, ini)
                fail = True
                with self.assertRaises(FetchError) as caught:
                    await fetch_subscription(url, client, allow_cache_fallback=True)
                self.assertEqual(caught.exception.kind, "security")
                with self.assertRaises(FetchError):
                    await fetch_text_cached(ini_url, client, cache_kind="ini", allow_cache_fallback=True)
                with self.assertRaises(FetchError):
                    await fetch_base(client, ini)
                self.assertEqual(attempts, list(bodies))
                self.assertEqual(client.merge_cache_fallbacks, [])

    async def test_fetch_text_cached_live_fallback_and_security_boundaries(self):
        ini_url = "https://gist.example/raw/config.ini?token=ini-secret"
        ini_hash = hashlib.sha256(ini_url.encode("utf-8")).hexdigest()
        valid_ini = "[custom]\ncustom_proxy_group=Proxy`select`.*\n"

        with tempfile.TemporaryDirectory() as tmp:
            cache_root = Path(tmp) / "data"
            mode = {"state": "503"}

            def handler(request: httpx.Request) -> httpx.Response:
                st = mode["state"]
                if st == "ok":
                    return httpx.Response(200, text=valid_ini)
                if st == "503":
                    return httpx.Response(503, content=b"unavailable")
                if st == "429":
                    return httpx.Response(429, content=b"too many requests")
                if st == "timeout":
                    raise httpx.ConnectTimeout("timeout", request=request)
                if st == "ssrf":
                    return httpx.Response(302, headers={"Location": "https://10.0.0.1/ini"})
                if st == "size":
                    return httpx.Response(200, content=b"a" * 4096)
                raise AssertionError(st)

            def validate_ini(text: str) -> None:
                if "custom_proxy_group=" not in text:
                    raise ValueError("invalid ini")

            async with mock_client(handler, cache_root=cache_root, max_bytes=1024) as client:
                # First run with no cache + 503 raises FetchError even when allow_cache_fallback=True.
                with self.assertRaises(FetchError):
                    await fetch_text_cached(
                        ini_url, client, cache_kind="ini",
                        allow_cache_fallback=True, validator=validate_ini,
                    )

                # Live fetch succeeds and writes rule cache without URL/token.
                mode["state"] = "ok"
                text, from_cache = await fetch_text_cached(
                    ini_url, client, cache_kind="ini",
                    allow_cache_fallback=True, validator=validate_ini,
                )
                self.assertEqual(text, valid_ini)
                self.assertFalse(from_cache)
                cache_file = cache_root / "rule-cache" / f"ini-{ini_hash}.txt"
                self.assertTrue(cache_file.is_file())
                self.assertNotIn("ini-secret", cache_file.read_text(encoding="utf-8"))

                # Default allow_cache_fallback=False still fails on 503.
                mode["state"] = "503"
                with self.assertRaises(FetchError):
                    await fetch_text_cached(ini_url, client, cache_kind="ini", validator=validate_ini)

                # Transient failures fall back to cache when allow_cache_fallback=True.
                for st in ("503", "429", "timeout"):
                    with self.subTest(state=st):
                        mode["state"] = st
                        client.merge_cache_fallbacks.clear()
                        cached_text, used_cache = await fetch_text_cached(
                            ini_url, client, cache_kind="ini",
                            allow_cache_fallback=True, validator=validate_ini,
                        )
                        self.assertEqual(cached_text, valid_ini)
                        self.assertTrue(used_cache)
                        self.assertEqual(client.merge_cache_fallbacks, ["ini"])

                # SSRF and response-size limit NEVER fall back to cache.
                for blocked in ("ssrf", "size"):
                    with self.subTest(blocked=blocked):
                        mode["state"] = blocked
                        with self.assertRaises(FetchError):
                            await fetch_text_cached(
                                ini_url, client, cache_kind="ini",
                                allow_cache_fallback=True, validator=validate_ini,
                            )

                # Expired cache is ignored.
                mode["state"] = "503"
                old = time.time() - (200 * 3600)
                os.utime(cache_file, (old, old))
                with self.assertRaises(FetchError):
                    await fetch_text_cached(
                        ini_url, client, cache_kind="ini",
                        allow_cache_fallback=True, validator=validate_ini,
                    )

    async def test_convert_base_cache_fallback_and_uncached_503_failure(self):
        base_url = "https://gist.example/raw/base_jay.yaml?token=base-secret"
        base_hash = hashlib.sha256(base_url.encode("utf-8")).hexdigest()
        ini_text = (
            "[custom]\n"
            f"clash_rule_base={base_url}\n"
            "custom_proxy_group=Proxy`select`.*\n"
            "ruleset=Proxy,[]FINAL\n"
        )
        base_yaml = (
            "mixed-port: 7899\n"
            "mode: rule\n"
            "dns:\n"
            "  enable: true\n"
            "  enhanced-mode: fake-ip\n"
        )
        proxies = [{"name": "HK-1", "type": "http", "server": "1.2.3.4", "port": 8080}]

        with tempfile.TemporaryDirectory() as tmp:
            cache_root = Path(tmp) / "data"
            mode = {"state": "503"}

            def handler(request: httpx.Request) -> httpx.Response:
                st = mode["state"]
                if st == "ok":
                    return httpx.Response(200, text=base_yaml)
                if st == "503":
                    return httpx.Response(503, content=b"service unavailable")
                if st == "404":
                    return httpx.Response(404, content=b"missing")
                if st == "ssrf":
                    return httpx.Response(302, headers={"Location": "https://127.0.0.1/base.yaml"})
                if st == "size":
                    return httpx.Response(200, content=b"b" * 4096)
                raise AssertionError(st)

            async with mock_client(handler, cache_root=cache_root, max_bytes=1024) as client:
                # 1. First run without cache encountering 503 MUST raise FetchError("convert", ...).
                with self.assertRaises(FetchError) as caught:
                    await convert(proxies, ini_text, client)
                self.assertEqual(caught.exception.step, "convert")

                # 2. Online fetch succeeds and saves <cache_root>/rule-cache/base-<sha256>.yaml.
                mode["state"] = "ok"
                doc, stats = await convert(proxies, ini_text, client)
                self.assertEqual(doc["mixed-port"], 7899)
                self.assertFalse(stats.get("base_cached_fallback", False))
                cache_file = cache_root / "rule-cache" / f"base-{base_hash}.yaml"
                self.assertTrue(cache_file.is_file())
                self.assertNotIn("base-secret", cache_file.read_text(encoding="utf-8"))

                # 3. Subsequent 503 falls back to cached base and flags stats["base_cached_fallback"].
                mode["state"] = "503"
                client.merge_cache_fallbacks.clear()
                doc2, stats2 = await convert(proxies, ini_text, client)
                self.assertEqual(doc2["mixed-port"], 7899)
                self.assertEqual(doc2["dns"]["enhanced-mode"], "fake-ip")
                self.assertTrue(stats2.get("base_cached_fallback"))
                self.assertIn("clash_rule_base", client.merge_cache_fallbacks)

                # 4. Subsequent live success clears base_cached_fallback flag.
                mode["state"] = "ok"
                _, stats3 = await convert(proxies, ini_text, client)
                self.assertFalse(stats3.get("base_cached_fallback", False))

                # 5. SSRF / size limit / 404 NEVER fall back to cached base.
                for blocked in ("ssrf", "size", "404"):
                    with self.subTest(blocked=blocked):
                        mode["state"] = blocked
                        with self.assertRaises(FetchError) as err:
                            await fetch_base(client, IniData(base_url=base_url))
                        self.assertEqual(err.exception.step, "convert")

                # 6. Expired cache does NOT fall back on 503.
                mode["state"] = "503"
                old = time.time() - (200 * 3600)
                os.utime(cache_file, (old, old))
                with self.assertRaises(FetchError) as expired_err:
                    await convert(proxies, ini_text, client)
                self.assertEqual(expired_err.exception.step, "convert")


if __name__ == "__main__":
    unittest.main()
