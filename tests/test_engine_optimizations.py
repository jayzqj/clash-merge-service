"""Unit and real-core tests for engine optimizations (dual-stack DNS, SmartShuffle,
ExitLane concurrency in standard mode, MMDB fallback, sticky fronts, dead-backend early stop,
extended backend detection, and pipeline integration)."""
from __future__ import annotations

import copy
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import httpx

from app import pipeline
from app.config import Config, DEFAULTS
from app.decision_store import DecisionRecorder
from app.dialer import fill_backend_groups, inject_dialer, is_backend, is_static
from app.fixed_exit import DYNAMIC, ExitHistory
from app.merge import config_id, dedup_key
from app.progress import RunProgress
from app.purity import (
    DEFAULT_CHECK_DNS,
    DEFAULT_CHECK_HOSTS,
    ExitLane,
    MihomoChecker,
    build_mihomo_config,
    smart_shuffle_proxies,
)


def make_node(name: str, port: int, server: str = "8.8.4.4", protocol: str = "vless", **extra) -> dict:
    return {"name": name, "type": protocol, "server": server, "port": port, **extra}


def find_mihomo_binary() -> Path | None:
    candidates = [
        os.environ.get("MIHOMO_BIN", ""),
        str(Path(__file__).resolve().parents[1] / "vendor" / "clash-merge-mihomo.exe"),
        shutil.which("mihomo") or "",
    ]
    for raw in candidates:
        if raw and Path(raw).is_file():
            return Path(raw).resolve()
    return None


class ConfigAndDialerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "output").mkdir()
        data = copy.deepcopy(DEFAULTS)
        data.update(
            notify_enabled=False,
            output_path=str(self.root / "output" / "out.yaml"),
            mihomo_workdir=str(self.root),
            subscriptions=[{"id": "s1", "url": "https://example.invalid/sub"}],
        )
        self.cfg = Config(data=data, path=self.root / "config.json")

    def test_new_defaults_and_validation(self):
        self.assertEqual(self.cfg.validate(), [])
        self.assertEqual(self.cfg.data["backend_keywords"], ["静态"])
        self.assertEqual(self.cfg.data["dynamic_exit_ttl_days"], 7)
        self.assertEqual(self.cfg.data["source_cache_ttl_hours"], 48)
        self.assertEqual(self.cfg.data["rule_cache_ttl_hours"], 168)
        self.assertEqual(self.cfg.data["exit_dedup_mode"], "exit_protocol")
        self.assertEqual(self.cfg.data["exit_dedup_max_per_exit"], 1)
        self.assertIs(self.cfg.data["purity_keep_unscored_on_rate_limit"], False)
        self.assertIs(self.cfg.data["check_dns_enabled"], True)
        self.assertIs(self.cfg.data["shuffle_test_order"], True)

        invalid_cases = [
            ("backend_keywords", [""]),
            ("backend_keywords", "静态"),
            ("dynamic_exit_ttl_days", -1),
            ("dynamic_exit_ttl_days", 366),
            ("dynamic_exit_ttl_days", True),
            ("source_cache_ttl_hours", 721),
            ("rule_cache_ttl_hours", -1),
            ("exit_dedup_mode", "invalid"),
            ("exit_dedup_max_per_exit", 0),
            ("exit_dedup_max_per_exit", 11),
            ("purity_keep_unscored_on_rate_limit", "false"),
            ("check_dns_enabled", 1),
            ("shuffle_test_order", "yes"),
        ]
        for key, bad_val in invalid_cases:
            with self.subTest(key=key, bad_val=bad_val):
                bad = Config(data={**copy.deepcopy(self.cfg.data), key: bad_val}, path=self.cfg.path)
                self.assertTrue(bad.validate(), f"Expected validation error for {key}={bad_val!r}")

    def test_extended_backend_recognition_without_mutating_dedup_key(self):
        socks = make_node("US ISP-Home 01", 1080, protocol="socks5")
        ordinary = make_node("US 普通", 443, protocol="vless")
        marked = make_node("US marked", 1081, protocol="socks5", **{"dialer-proxy": "verified"})
        key_before = dedup_key(socks)

        self.assertFalse(is_static(socks))
        self.assertTrue(is_static(socks, keywords=["静态", "isp-home"]))
        self.assertTrue(is_backend(socks, keywords=["静态", "ISP-HOME"]))
        self.assertTrue(is_backend(marked))
        self.assertFalse(is_backend(marked, backend_keys=set()))
        self.assertFalse(is_backend(dict(ordinary, _backend_source=True)))
        self.assertTrue(is_backend(ordinary, backend_keys={dedup_key(ordinary)}))
        self.assertEqual(dedup_key(socks), key_before)

        proxies = [copy.deepcopy(socks), copy.deepcopy(ordinary)]
        stats = inject_dialer(proxies, "前置组", backend_keywords=["静态", "isp-home"])
        self.assertEqual(stats["backend_tcp_injected"], 1)
        self.assertEqual(proxies[0]["dialer-proxy"], "前置组")
        self.assertNotIn("dialer-proxy", proxies[1])

        doc = {"proxy-groups": [{"name": "🎯 链式代理后置分组", "type": "select", "proxies": ["REJECT"]}]}
        filled = fill_backend_groups(doc, proxies, backend_keywords=["静态", "isp-home"])
        self.assertEqual(filled, {"🎯 链式代理后置分组": 1})
        self.assertEqual(doc["proxy-groups"][0]["proxies"], ["US ISP-Home 01"])


class BuildConfigAndDnsTests(unittest.TestCase):
    def test_ipv4_prefer_unified_delay_and_trusted_dns_config(self):
        domain_node = make_node("domain", 443, server="v6only.example.invalid")
        v4_node = make_node("v4", 443, server="1.2.3.4")
        v6_node = make_node("v6", 443, server="2001:db8::1")
        explicit = make_node("exp", 443, server="exp.example.invalid", **{"ip-version": "ipv6"})

        doc = build_mihomo_config(
            [domain_node, v4_node, v6_node, explicit],
            None, 7890, 9090,
            dns_config=DEFAULT_CHECK_DNS,
        )
        self.assertTrue(doc["unified-delay"])
        self.assertTrue(doc["ipv6"])
        self.assertEqual(doc["proxies"][0]["ip-version"], "ipv4-prefer")
        self.assertNotIn("ip-version", doc["proxies"][1])
        self.assertNotIn("ip-version", doc["proxies"][2])
        self.assertEqual(doc["proxies"][3]["ip-version"], "ipv6")
        self.assertEqual(doc["hosts"], DEFAULT_CHECK_HOSTS)
        self.assertTrue(doc["dns"]["enable"])
        self.assertTrue(doc["dns"]["ipv6"])
        self.assertTrue(doc["dns"]["use-hosts"])
        self.assertTrue(doc["dns"]["use-system-hosts"])
        self.assertEqual(
            doc["dns"]["nameserver-policy"]["localhost,+.localhost,+.local,+.invalid"],
            "system",
        )
        self.assertEqual(
            doc["dns"]["proxy-server-nameserver-policy"]["localhost,+.localhost,+.local,+.invalid"],
            "system",
        )

        doc_no_dns = build_mihomo_config([domain_node], None, 7890, 9090, dns_config=None)
        self.assertNotIn("dns", doc_no_dns)
        self.assertNotIn("hosts", doc_no_dns)

    def test_real_mihomo_accepts_trusted_dns_unified_delay_and_exit_lanes(self):
        binary = find_mihomo_binary()
        if binary is None:
            self.skipTest("mihomo binary not available")

        class PingHandler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                self.send_response(204)
                self.end_headers()

            def do_HEAD(self):
                self.send_response(204)
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), PingHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        with tempfile.TemporaryDirectory() as folder:
            with socket.socket() as m_sock, socket.socket() as c_sock:
                m_sock.bind(("127.0.0.1", 0))
                c_sock.bind(("127.0.0.1", 0))
                mixed_port = m_sock.getsockname()[1]
                ctrl_port = c_sock.getsockname()[1]
            data = copy.deepcopy(DEFAULTS)
            data.update(
                mihomo_bin=str(binary),
                mihomo_workdir=folder,
                mihomo_mixed_port=mixed_port,
                mihomo_controller_port=ctrl_port,
                connectivity_enabled=True,
                connectivity_url=f"http://localhost:{srv.server_port}/ping",
                connectivity_timeout_ms=2000,
                connectivity_rounds=3,
                check_dns_enabled=True,
                purity_enabled=False,
            )
            cfg = Config(data=data, path=Path(folder) / "config.json")
            nodes = [
                {"name": "direct-1", "type": "direct"},
                {"name": "direct-2", "type": "direct"},
                {"name": "direct-3", "type": "direct"},
            ]
            checker = MihomoChecker(cfg)
            try:
                self.assertTrue(checker.start(nodes))
                self.assertEqual(len(checker.exit_lanes), 3)
                cfg_yaml = Path(folder) / "config.yaml"
                res = subprocess.run(
                    [str(binary), "-t", "-f", str(cfg_yaml), "-d", folder],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                with patch("app.purity.FALLBACK_URL", cfg.data["connectivity_url"]):
                    passed = checker.connection_batch(nodes)
                self.assertEqual(set(passed), {"direct-1", "direct-2", "direct-3"})
            finally:
                checker.stop()


class SmartShuffleTests(unittest.TestCase):
    def test_worker_batches_interleave_entries_only_on_enabled_initial_checks(self):
        a = [make_node(f"A{i}", 1000 + i, "1.1.1.1") for i in range(6)]
        b = [make_node(f"B{i}", 2000 + i, "8.8.8.8") for i in range(6)]
        mixed = [p for pair in zip(a, b) for p in pair]

        def start(worker, shard):
            worker.proc = Mock()
            worker.proc.poll.return_value = None
            return True

        def sample(worker, batch, *, start=0):
            batches[worker.worker_id].append((start, [p["name"] for p in batch]))
            return {}

        with (tempfile.TemporaryDirectory() as folder,
              patch.object(MihomoChecker, "start", start),
              patch.object(MihomoChecker, "stop"),
              patch.object(MihomoChecker, "connection_batch", sample)):
            for nodes, enabled, retest in ((a + b, True, False), (mixed, True, False),
                                           (a + b, False, False), (a + b, True, True)):
                with self.subTest(first_pair=nodes[:2], enabled=enabled, retest=retest):
                    data = dict(DEFAULTS, mihomo_workdir=folder, purity_workers=2,
                                connectivity_batch_size=3, shuffle_test_order=enabled)
                    checker = MihomoChecker(Config(data, Path(folder) / "config.json"))
                    original = copy.deepcopy(nodes)
                    batches = [[], []]
                    if retest:
                        records = checker._run_stage(nodes, retest=True)
                    else:
                        records = checker.check_all(nodes)
                        self.assertEqual(list(records), list(map(dedup_key, original)))
                    self.assertEqual(nodes, original)
                    self.assertEqual(len(records), 12)
                    for worker, calls in enumerate(batches):
                        size = 2 if retest else 3
                        self.assertEqual([offset for offset, _ in calls], list(range(0, 6, size)))
                        names = [name for _, batch in calls for name in batch]
                        expected = [p["name"] for p in original[worker::2]]
                        if enabled and not retest:
                            for _, batch in calls:
                                self.assertEqual(len(batch), 3)
                                self.assertEqual({name[0] for name in batch}, {"A", "B"})
                            self.assertEqual(sum(name.startswith("A") for name in names), 3)
                        else:
                            self.assertEqual(names, expected)

    def test_preserves_order_within_single_batch_or_single_bucket(self):
        same_subnet = [make_node(f"n{i}", 1000 + i, server=f"8.8.4.{i + 1}") for i in range(6)]
        self.assertEqual(smart_shuffle_proxies(same_subnet, batch_size=2), same_subnet)

        mixed = [
            make_node("a1", 1, server="1.1.1.1"),
            make_node("a2", 2, server="1.1.1.2"),
            make_node("b1", 3, server="2.2.2.1"),
            make_node("c1", 4, server="s1.alpha.example"),
        ]
        self.assertEqual(smart_shuffle_proxies(mixed, batch_size=4), mixed)
        self.assertEqual(smart_shuffle_proxies(mixed, batch_size=50), mixed)

    def test_deterministic_round_robin_across_domains_and_subnets(self):
        proxies = [
            make_node("A1", 1, server="1.2.3.10"),
            make_node("A2", 2, server="1.2.3.20"),
            make_node("A3", 3, server="1.2.3.30"),
            make_node("B1", 4, server="9.9.9.1", **{"ws-opts": {"headers": {"Host": "edge1.sub.airport.com"}}}),
            make_node("B2", 5, server="9.9.9.2", servername="edge2.airport.com"),
            make_node("C1", 6, server="2001:db8:abcd:1::1"),
            make_node("C2", 7, server="2001:db8:abcd:2::9"),
        ]
        first = smart_shuffle_proxies(proxies, batch_size=3)
        second = smart_shuffle_proxies(proxies, batch_size=3)
        self.assertEqual(first, second)
        self.assertEqual([p["name"] for p in first], ["A1", "B1", "C1", "A2", "B2", "C2", "A3"])


class StandardModeExitLaneTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        data = copy.deepcopy(DEFAULTS)
        data.update(
            mihomo_workdir=str(self.root),
            connectivity_enabled=True,
            connectivity_batch_size=4,
            purity_enabled=True,
            notify_enabled=False,
        )
        self.cfg = Config(data=data, path=self.root / "config.json")

    def test_strict_trace_split_scores_only_the_stable_exit(self):
        self.cfg.data.update(exit_verification="strict", exit_policy="fixed", included_countries=["US"])
        general = "8.8.8.8"
        proxy = make_node("line", 443)
        for trace, allowed in (("104.28.3.4", True), ("1.1.1.1", False)):
            with self.subTest(trace=trace):
                checker = MihomoChecker(self.cfg)
                checker.exit_history = ExitHistory(self.cfg)
                checker.score_cache = Mock()
                checker.score_cache.check.side_effect = lambda ip, field, fetch, enabled: fetch()
                record = dict(connected=True, exit_samples=[[general] * 3] * 2)
                response = httpx.Response(200, request=httpx.Request("GET", checker.info_url),
                                          json={"ip": general, "countryCode": "US", "fraudScore": 5})
                with (patch.object(checker, "_select"),
                      patch.object(checker, "_query_exit", return_value=(trace, "JP", None)),
                      patch.object(checker, "_info_once", return_value=response) as info):
                    checker._score_connected(checker, proxy, record)
                self.assertEqual(record["trace_ip"], trace)
                self.assertEqual(record["exit_ip"], general)
                self.assertNotEqual(record.get("country"), "JP")
                checker.exit_history.verify([proxy], {dedup_key(proxy): record})
                if allowed:
                    self.assertNotIn("exit_precheck_rejected", record)
                    self.assertEqual(checker.score_cache.check.call_args.args[0], general)
                    info.assert_called_once()
                    self.assertEqual(record["cf_warp_split_ip"], trace)
                    self.assertTrue(record["fixed_exit"])
                    self.assertEqual(record["exit_ip"], general)
                    self.assertEqual(record["country"], "US")
                    self.assertEqual(record["score"], 5)
                else:
                    info.assert_not_called()
                    checker.score_cache.check.assert_not_called()
                    self.assertTrue(record["exit_precheck_rejected"])
                    self.assertEqual(record["exit_rejection"], DYNAMIC)

    def test_standard_mode_parallel_exit_lanes_have_no_crosstalk(self):
        checker = MihomoChecker(self.cfg)
        checker.exit_history = ExitHistory(self.cfg)
        nodes = [make_node(f"JP-{i}", 1000 + i, server=f"node{i}.invalid") for i in range(4)]

        barrier = threading.Barrier(2, timeout=5)
        active_lanes: set[ExitLane] = set()
        active_lock = threading.Lock()
        lane_selected: dict[ExitLane, str] = {}
        seen_channels: list[ExitLane] = []

        def fake_start(worker, shard):
            worker.proc = Mock()
            worker.proc.poll.return_value = None
            worker.exit_lanes = [ExitLane(worker, 20001), ExitLane(worker, 20002)]
            return True

        def fake_select(worker, name, group="MERGE-CHECK"):
            for lane in worker.exit_lanes:
                if lane.group == group:
                    lane_selected[lane] = name
                    return

        def fake_sample(channel, proxy):
            self.assertIsInstance(channel, ExitLane)
            with active_lock:
                self.assertNotIn(channel, active_lanes)
                active_lanes.add(channel)
                seen_channels.append(channel)
            try:
                channel._select(proxy["name"])
                barrier.wait()
                self.assertEqual(lane_selected[channel], proxy["name"])
                idx = int(proxy["name"].split("-")[1])
                ip = f"8.8.4.{idx + 1}"
                return [[ip] * 3, [ip] * 3]
            finally:
                with active_lock:
                    active_lanes.remove(channel)

        def fake_score(owner, channel, proxy, record):
            self.assertIsInstance(channel, ExitLane)
            self.assertEqual(lane_selected[channel], proxy["name"])
            idx = int(proxy["name"].split("-")[1])
            record.update(exit_ip=f"8.8.4.{idx + 1}", measured=True, score=idx + 1, country="JP")

        with patch.object(MihomoChecker, "start", fake_start), \
             patch.object(MihomoChecker, "stop"), \
             patch.object(MihomoChecker, "_select", fake_select), \
             patch.object(MihomoChecker, "connection_batch", side_effect=lambda batch, start=0: {p["name"]: 10 for p in batch}), \
             patch("app.purity.sample_exit", side_effect=fake_sample), \
             patch.object(MihomoChecker, "_score_connected", fake_score):
            results = checker._check_shard(nodes, 0)

        self.assertEqual(len(results), 4)
        self.assertEqual(len(set(seen_channels)), 2)
        for idx, proxy in enumerate(nodes):
            rec = results[dedup_key(proxy)]
            self.assertTrue(rec["connected"])
            self.assertEqual(rec["exit_ip"], f"8.8.4.{idx + 1}")
            self.assertEqual(rec["score"], idx + 1)

    def test_worker_lanes_run_trace_and_scoring_with_their_own_sessions(self):
        owner = MihomoChecker(self.cfg)
        owner.exit_history = ExitHistory(self.cfg)
        nodes = [make_node(f"line-{i}", 1100 + i) for i in range(2)]
        addresses = {p["name"]: f"8.8.8.{i + 1}" for i, p in enumerate(nodes)}
        selected = {}
        sessions = {}
        sync = threading.Barrier(2, timeout=5)

        def start(worker, shard):
            worker.proc = Mock()
            worker.proc.poll.return_value = None
            worker.exit_lanes = [ExitLane(worker, 21001), ExitLane(worker, 21002)]
            return True

        def select(worker, name, group):
            selected[group] = name

        def sample(lane, proxy):
            lane._select(proxy["name"])
            sync.wait()
            return [[addresses[proxy["name"]]] * 3] * 2

        def session(worker, timeout, headers, ipv4, proxy):
            lane = next(lane for lane in worker.exit_lanes if lane.password in proxy)
            name = selected[lane.group]
            sessions.setdefault(name, []).append(lane.port)
            ip = addresses[name]
            client = Mock()
            def get(url):
                request = httpx.Request("GET", url)
                if url == worker.info_url:
                    return httpx.Response(200, request=request, json={"ip": ip, "fraudScore": int(ip[-1])})
                return httpx.Response(503, request=request)
            client.get.side_effect = get
            return MagicMock(__enter__=Mock(return_value=client))

        with (patch.object(MihomoChecker, "start", start), patch.object(MihomoChecker, "stop"),
              patch.object(MihomoChecker, "_select", select),
              patch.object(MihomoChecker, "_score_session", session),
              patch.object(MihomoChecker, "connection_batch", return_value=dict.fromkeys(addresses, 10)),
              patch("app.purity.sample_exit", sample),
              patch("app.purity.lookup_mmdb_country", return_value="JP") as lookup):
            self.cfg.data["purity_workers"] = 1
            records = owner.check_all(nodes)
        for name, ports in sessions.items():
            self.assertEqual(len(set(ports)), 1)
            self.assertGreaterEqual(len(ports), 2)
        self.assertEqual({ports[0] for ports in sessions.values()}, {21001, 21002})
        self.assertEqual(lookup.call_count, 2)
        for p in nodes:
            rec = records[dedup_key(p)]
            self.assertEqual(rec["exit_ip"], addresses[p["name"]])
            self.assertEqual(rec["country"], "JP")
            self.assertEqual(rec["score"], int(rec["exit_ip"][-1]))

    def test_exit_lane_methods_bind_own_selector_and_socks5_port(self):
        checker = MihomoChecker(self.cfg)
        lane = ExitLane(checker, 23456)
        selected_calls = []

        def record_select(name, group="MERGE-CHECK"):
            selected_calls.append((name, group))

        resp = httpx.Response(
            200,
            request=httpx.Request("GET", checker.info_url),
            json={"ip": "1.1.1.1", "fraudScore": 4, "countryCode": "JP", "isResidential": False, "isBroadcast": False},
        )
        session_proxies = []

        class FakeSession:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def get(self, url):
                return resp

        def fake_session(timeout, headers, ipv4, proxy=None):
            session_proxies.append(proxy)
            return FakeSession()

        with patch.object(checker, "_select", side_effect=record_select), \
             patch.object(checker, "_score_session", side_effect=fake_session):
            out = lane.check_one(make_node("JP-lane", 443), exit_ip="1.1.1.1")

        self.assertEqual(out["score"], 4)
        self.assertEqual(out["country"], "JP")
        self.assertEqual(selected_calls, [("JP-lane", lane.group)])
        self.assertEqual(len(session_proxies), 1)
        self.assertIn(f"127.0.0.1:{lane.port}", session_proxies[0])
        self.assertIn(lane.password, session_proxies[0])

    def test_exit_only_mode_scores_concurrently_on_real_exit_lanes(self):
        self.cfg.data["connectivity_enabled"] = False
        checker = MihomoChecker(self.cfg)
        checker.exit_history = ExitHistory(self.cfg)
        checker.proc = Mock()
        checker.proc.poll.return_value = None
        checker.exit_lanes = [ExitLane(checker, 21001), ExitLane(checker, 21002)]
        barrier = threading.Barrier(2, timeout=5)
        nodes = [make_node(f"JP-{i}", 1000 + i) for i in range(2)]

        def fake_score(owner, channel, proxy, record):
            self.assertIsInstance(channel, ExitLane)
            barrier.wait()
            record.update(measured=True, score=3, country="JP")

        with patch("app.purity.sample_exit", return_value=[["1.1.1.1"] * 3, ["1.1.1.1"] * 3]), \
             patch.object(MihomoChecker, "_score_connected", fake_score):
            records = checker._check_by_exit(checker, nodes, None)

        self.assertEqual(len(records), 2)
        self.assertTrue(all(r["connected"] for r in records.values()))


class MmdbFallbackTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        data = copy.deepcopy(DEFAULTS)
        data.update(mihomo_workdir=str(self.root), notify_enabled=False, purity_enabled=False)
        self.cfg = Config(data=data, path=self.root / "config.json")

    def test_strict_transit_uses_actual_observation_before_country_filter(self):
        self.cfg.data.update(included_countries=["US"], exit_verification="strict", exit_policy="fixed")
        checker = MihomoChecker(self.cfg)
        checker.exit_history = ExitHistory(self.cfg)
        proxy = make_node("US -> HK", 443)
        sampled = "8.8.8.8"
        warp = "104.28.1.2"
        missing = (None, None, "timeout")
        for replies, countries, expected, reason, rejected in (
            ([missing, missing], {}, sampled, None, True),
            ([("9.9.9.9", None, "no country")] * 2, {sampled: "US"}, "9.9.9.9", DYNAMIC, True),
            ([(warp, "HK", None)], {sampled: "US"}, sampled, None, False),
            ([(warp, "US", None)], {sampled: "HK"}, sampled, None, True),
            ([missing, (warp, "US", None)], {}, warp, DYNAMIC, False),
            ([(warp, None, "no country")] * 2, {warp: "US"}, warp, DYNAMIC, False),
        ):
            record = {"connected": True, "exit_samples": [[sampled] * 3] * 2}
            with self.subTest(replies=replies, countries=countries), patch.object(checker, "_select"), \
                 patch.object(checker, "_query_exit", side_effect=replies) as query, \
                 patch("app.purity.lookup_mmdb_country", side_effect=lambda ip, dirs: countries.get(ip)):
                checker._score_connected(checker, proxy, record)
                self.assertTrue(query.called)
                self.assertEqual(record["exit_ip"], expected)
                self.assertEqual(checker.exit_history.evaluate(proxy, record)[0], reason)
                self.assertEqual(bool(record.get("country_rejected")), rejected)
                if expected == sampled and countries:
                    self.assertEqual(record["trace_ip"], warp)
                    self.assertEqual(record["country"], countries[sampled])

    def test_warp_trace_scores_general_exit_and_checks_mismatch_source(self):
        sampled = "8.8.8.8"
        warp = "104.28.1.2"
        proxy = make_node("HK -> US", 443)
        for url, reason in ((DEFAULTS["purity_info_url"], None), ("https://custom.example/score", DYNAMIC)):
            self.cfg.data.update(purity_enabled=True, purity_info_url=url, exit_verification="strict",
                                 exit_policy="fixed", included_countries=["US"])
            checker = MihomoChecker(self.cfg)
            checker.exit_history = ExitHistory(self.cfg)
            checker.probe_coordinator = Mock()
            checker.probe_coordinator.probe_dual.return_value = {
                "purity_mismatch_ip": "104.28.2.3", "purity_ip_mismatch": True,
            }
            record = {"connected": True, "exit_samples": [[sampled] * 3] * 2}
            with self.subTest(url=url), patch.object(checker, "_select"), \
                 patch.object(checker, "_query_exit", return_value=(warp, "HK", None)), \
                 patch("app.purity.lookup_mmdb_country", return_value="US"):
                checker._score_connected(checker, proxy, record)
                self.assertEqual(checker.probe_coordinator.probe_dual.call_args.args[0], sampled)
                self.assertEqual(record["country"], "US")
                self.assertEqual(checker.exit_history.evaluate(proxy, record)[0], reason)

    def test_transit_country_uses_sampled_exit_when_geo_services_fail(self):
        self.cfg.data.update(included_countries=["JP"], exit_verification="strict")
        checker = MihomoChecker(self.cfg)
        proxy = make_node("香港 -> 日本", 443)
        record = {"connected": True, "exit_samples": [["8.8.8.8"] * 3] * 2}
        with patch("app.purity.lookup_mmdb_country", return_value="JP"), \
             patch.object(checker, "_select"), \
             patch.object(checker, "_query_exit", return_value=(None, None, "timeout")):
            checker._score_connected(checker, proxy, record)
        self.assertEqual(record.get("country"), "JP")
        self.assertEqual(record.get("exit_ip"), "8.8.8.8")
        self.assertNotIn("country_rejected", record)

    def test_strict_transit_name_queries_exit_without_purity_or_mmdb(self):
        self.cfg.data.update(exit_verification="strict", included_countries=["US"])
        checker = MihomoChecker(self.cfg)
        proxy = make_node("🇭🇰 → 🇺🇸 中转", 443)
        record = dict(connected=True, exit_samples=[["8.8.8.8"] * 3] * 2)
        with (patch.object(checker, "_select") as select,
              patch.object(checker, "_query_exit", return_value=("8.8.8.8", "US", None)) as query,
              patch("app.purity.lookup_mmdb_country", return_value=None)):
            checker._score_connected(checker, proxy, record)

        select.assert_called_once_with(proxy["name"])
        query.assert_called_once()
        self.assertEqual(record["trace_ip"], "8.8.8.8")
        self.assertEqual(record["country"], "US")
        self.assertNotIn("country_rejected", record)

    def test_worker_uses_main_database_and_rejects_unconfirmed_or_conflicting_ips(self):
        checker = MihomoChecker(self.cfg, worker_id=2)
        lane = ExitLane(checker, 21001)
        record = dict(exit_ip="8.8.8.8", exit_samples=[["8.8.8.8"] * 3] * 2)
        with patch("app.purity.lookup_mmdb_country", return_value="US") as lookup:
            for change in (dict(exit_samples=[]), dict(trace_ip="1.1.1.1"),
                           dict(purity_mismatch_ip="1.1.1.1"), dict(exit_unverified=True),
                           dict(country="JP"), dict(exit_ip_sites={"1.1.1.1": ["trace"]})):
                sample = dict(record, **change)
                self.assertIsNone(lane._apply_mmdb_fallback(sample))
                self.assertEqual(sample, dict(record, **change))
            lookup.assert_not_called()
            self.assertEqual(lane._apply_mmdb_fallback(record), "US")
            dirs = lookup.call_args.args[1]
            self.assertEqual(dirs[0], self.root)
            self.assertNotIn(checker.workdir, dirs)

    def test_exit_trace_and_score_connected_fill_country_via_mmdb_callback(self):
        checker = MihomoChecker(self.cfg)
        proxy = make_node("unlabeled", 443)
        record = {"connected": True, "exit_samples": [["8.8.8.8"] * 3] * 2, "exit_ip": "8.8.8.8"}

        mmdb_calls = []

        def fake_mmdb(ip, dirs):
            mmdb_calls.append((ip, dirs))
            return "US"

        with patch("app.purity.lookup_mmdb_country", fake_mmdb), \
             patch.object(checker, "_select"), \
             patch.object(checker, "_query_exit", return_value=("8.8.8.8", None, "缺少有效地区")):
            ip, cc = checker._exit_trace(proxy, record)

        self.assertEqual((ip, cc), ("8.8.8.8", "US"))
        self.assertEqual(record["country"], "US")
        self.assertEqual(record["exit_lookup"], "mmdb")
        self.assertFalse(record["exit_ip_only"])
        self.assertNotIn("exit_error", record)
        self.assertEqual(mmdb_calls[0][0], "8.8.8.8")

        # Also verify _score_connected fallback when IPPure omits countryCode
        self.cfg.data["purity_enabled"] = True
        checker2 = MihomoChecker(self.cfg)
        record2 = {"connected": True, "exit_samples": [["1.1.1.1"] * 3] * 2}
        resp = httpx.Response(
            200,
            request=httpx.Request("GET", checker2.info_url),
            json={"ip": "1.1.1.1", "fraudScore": 5},
        )
        with patch("app.purity.lookup_mmdb_country", fake_mmdb), \
             patch.object(checker2, "_select"), \
             patch.object(checker2, "_info_once", return_value=resp):
            checker2._score_connected(checker2, proxy, record2)
        self.assertEqual(record2["country"], "US")
        self.assertEqual(record2["exit_lookup"], "mmdb")


class BackendStickyAndEarlyStopTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        data = copy.deepcopy(DEFAULTS)
        data.update(mihomo_workdir=str(self.root), notify_enabled=False, purity_workers=1)
        self.cfg = Config(data=data, path=self.root / "config.json")

    def test_sticky_front_hits_first_and_fallback_skips_already_tried_front(self):
        fronts = [make_node(f"F{i}", 100 + i, server=f"1.1.{i}.1") for i in range(3)]
        b_hit = make_node("静态-hit", 8001, protocol="http")
        b_miss = make_node("静态-miss", 8002, protocol="http")

        checker = MihomoChecker(self.cfg)
        checker.prev_front_map = {
            config_id(b_hit): config_id(fronts[2]),
            config_id(b_miss): config_id(fronts[1]),
        }
        calls = []

        def fake_stage(nodes, front=None, **kwargs):
            calls.append(([p["name"] for p in nodes], front["name"] if front else None))
            out = {}
            for p in nodes:
                ok = (p == b_hit and front == fronts[2]) or (p == b_miss and front == fronts[2])
                out[dedup_key(p)] = {
                    "connected": ok,
                    "connectivity_successes": 3 if ok else 0,
                    "front_key": dedup_key(front) if front else None,
                }
            return out

        with patch.object(checker, "_run_stage", side_effect=fake_stage):
            records, pending, attempts, tried = checker._check_backends([b_hit, b_miss], fronts, units=4)

        self.assertEqual(pending, [])
        self.assertEqual(records[dedup_key(b_hit)]["front_key"], dedup_key(fronts[2]))
        self.assertEqual(records[dedup_key(b_miss)]["front_key"], dedup_key(fronts[2]))
        # b_hit succeeded on its sticky front F2 immediately;
        # b_miss tried sticky F1 -> failed -> fallback F0 -> skipped F1 -> succeeded on F2.
        self.assertEqual(calls[0], (["静态-hit"], "F2"))
        self.assertEqual(calls[1], (["静态-miss"], "F1"))
        self.assertEqual(calls[2], (["静态-miss"], "F0"))
        self.assertEqual(calls[3], (["静态-miss"], "F2"))
        self.assertEqual(attempts, 4)

    def healthy_fronts(self, fronts):
        return {dedup_key(front): dict(connected=True, connectivity_attempts=3,
                                       connectivity_successes=3, exit_ip=f"8.8.4.{i + 1}",
                                       country=("US", "JP")[i % 2], fixed_exit=True)
                for i, front in enumerate(fronts)}

    def zero(self, front):
        return dict(connected=False, connectivity_attempts=3, connectivity_successes=0,
                    connectivity_targets=[dict(attempts=3, successes=0, failures={"检测请求超时": 3})],
                    front_key=dedup_key(front))

    def test_dead_backend_early_stops_only_after_four_independent_healthy_fronts(self):
        fronts = [make_node(f"F{i}", 100 + i, server=f"1.1.{i}.1",
                            protocol=("vless", "ss")[i % 2]) for i in range(6)]
        dead = make_node("静态-dead", 9001, protocol="http")
        flaky = make_node("静态-flaky", 9002, protocol="http")

        checker = MihomoChecker(self.cfg)
        self.cfg.data["purity_delay_screen"] = False
        progress = RunProgress()
        checker.progress = progress.update
        progress.update(total=8, total_nodes=2)
        tried_by_node: dict[str, list[str]] = {"静态-dead": [], "静态-flaky": []}

        def fake_stage(nodes, front=None, **kwargs):
            out = {}
            for p in nodes:
                tried_by_node[p["name"]].append(front["name"])
                if p == flaky and front == fronts[2]:
                    # 1/3 connectivity sample -> resets consecutive zero streak!
                    out[dedup_key(p)] = {"connected": False, "connectivity_successes": 1, "front_key": dedup_key(front)}
                elif p == flaky and front == fronts[5]:
                    out[dedup_key(p)] = {"connected": True, "connectivity_successes": 3, "front_key": dedup_key(front)}
                else:
                    out[dedup_key(p)] = self.zero(front)
            return out

        with patch.object(checker, "_run_stage", side_effect=fake_stage):
            records, pending, attempts, tried = checker._check_backends(
                [dead, flaky], fronts, units=4, front_results=self.healthy_fronts(fronts))

        self.assertEqual(tried_by_node["静态-dead"], ["F0", "F1", "F2", "F3"])
        self.assertTrue(records[dedup_key(dead)].get("backend_dead_early_stop"))
        self.assertEqual(tried_by_node["静态-flaky"], ["F0", "F1", "F2", "F3", "F4", "F5"])
        self.assertTrue(records[dedup_key(flaky)]["connected"])
        self.assertEqual(pending, [])
        self.assertEqual(progress.completed_nodes, 1)

    def test_incomplete_or_correlated_failures_reach_the_working_front(self):
        back = make_node("back", 8080, protocol="http")
        checker = MihomoChecker(self.cfg)
        for case in ("two_servers", "same_exit", "skipped", "missing", "partial", "short", "protocol", "country"):
            with self.subTest(case=case):
                fronts = [make_node(f"F{i}", i + 1, server=f"1.1.{i // 2 if case == 'two_servers' else i}.1",
                                    protocol="ss" if i % 2 and case != "protocol" else "vless") for i in range(5)]
                healthy = self.healthy_fronts(fronts)
                first = healthy[dedup_key(fronts[0])]
                if case == "skipped":
                    first["connectivity_skipped"] = True
                if case == "same_exit":
                    first["exit_ip"] = "8.8.4.2"
                if case == "country":
                    for evidence in healthy.values():
                        evidence["country"] = "US"

                def stage(nodes, front):
                    record = self.zero(front)
                    if case == "missing":
                        record.pop("connectivity_targets")
                    if case == "short":
                        record["connectivity_targets"][0]["attempts"] = 2
                    if case == "partial":
                        record["connectivity_targets"].insert(0, dict(attempts=3, successes=1))
                    record["connected"] = front == fronts[-1]
                    return {dedup_key(back): record}

                with patch.object(checker, "_run_stage", stage):
                    records, pending, attempts, _ = checker._check_backends([back], fronts, 4, healthy)
                self.assertEqual(attempts, 5)
                self.assertEqual(pending, [])
                self.assertTrue(records[dedup_key(back)]["connected"])

    def test_primary_response_prevents_early_stop_when_fallback_fails(self):
        checker = MihomoChecker(self.cfg)
        fronts = [make_node(f"F{i}", 100 + i, server=f"1.1.{i}.1") for i in range(5)]
        backend = make_node("静态-flaky", 9002, protocol="http")
        key = dedup_key(backend)

        def stage(nodes, front=None, **kwargs):
            return {key: {"connected": front == fronts[-1], "connectivity_successes": 0,
                          "connectivity_targets": [{"successes": 1}, {"successes": 0}]}}

        with patch.object(checker, "_run_stage", side_effect=stage):
            records, pending, _, _ = checker._check_backends([backend], fronts, units=4)
        self.assertTrue(records[key]["connected"])
        self.assertEqual(pending, [])

    def test_dead_backend_does_not_early_stop_on_single_server_or_when_disabled(self):
        same_server_fronts = [make_node(f"F{i}", 100 + i, server="8.8.4.4") for i in range(6)]
        dead = make_node("静态-dead", 9001, protocol="http")
        checker = MihomoChecker(self.cfg)
        calls = []

        def fake_stage(nodes, front=None, **kwargs):
            calls.append(front["name"])
            return {dedup_key(dead): {"connected": False, "connectivity_successes": 0}}

        with patch.object(checker, "_run_stage", side_effect=fake_stage):
            records, pending, _, _ = checker._check_backends([dead], same_server_fronts, units=4)
        self.assertEqual(len(calls), 6)
        self.assertFalse(records[dedup_key(dead)].get("backend_dead_early_stop"))
        self.assertEqual(pending, [dead])

        # Disabled via backend_dead_early_stop=0
        self.cfg.data["backend_dead_early_stop"] = 0
        diff_server_fronts = [make_node(f"F{i}", 100 + i, server=f"1.1.{i}.1") for i in range(6)]
        calls.clear()
        with patch.object(checker, "_run_stage", side_effect=fake_stage):
            checker._check_backends([dead], diff_server_fronts, units=4)
        self.assertEqual(len(calls), 6)


class PipelineIntegrationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "output").mkdir()
        data = copy.deepcopy(DEFAULTS)
        data.update(
            notify_enabled=False,
            output_path=str(self.root / "output" / "out.yaml"),
            mihomo_workdir=str(self.root),
            exit_dedup_mode="entry_subnet",
            exit_dedup_max_per_exit=2,
        )
        self.cfg = Config(data=data, path=self.root / "config.json")

    async def test_source_cache_and_dedup_configuration(self):
        self.cfg.data.update(subscriptions=[dict(id="sub-1", url="https://a.invalid/sub", min_nodes=12)],
                             cloudflare_enabled=False, execution_start="00:00", execution_end="23:59")
        seen_sub = {}

        async def ext_fetch_sub(url, client, allow_cache_fallback=False, sub_id=None, min_nodes_override=None):
            seen_sub.update(url=url, allow_cache_fallback=allow_cache_fallback,
                            sub_id=sub_id, min_nodes_override=min_nodes_override)
            return [make_node("JP test", 443)]

        seen_ini = {}

        async def fake_cached(url, client, cache_kind=None, allow_cache_fallback=False, validator=None):
            seen_ini.update(url=url, cache_kind=cache_kind, allow_cache_fallback=allow_cache_fallback, validator=validator)
            client.merge_cache_fallbacks = ["ini"]
            return "[custom]\n", True

        report = {}
        client = SimpleNamespace(merge_cache_fallbacks=[], merge_routes={})
        with patch.object(pipeline, "fetch_text_cached", fake_cached):
            text, _ = await pipeline._fetch_ini(self.cfg, client, report)
        self.assertEqual(text, "[custom]\n")
        self.assertTrue(report["ini_cached_fallback"])
        self.assertEqual(seen_ini["cache_kind"], "ini")
        self.assertIs(seen_ini["allow_cache_fallback"], True)
        self.assertIs(seen_ini["validator"], pipeline._validate_ini)
        patched = "[custom]\npatched"
        with patch.object(pipeline, "fetch_text_cached", AsyncMock(return_value=(patched, False))):
            text2, _ = await pipeline._fetch_ini(self.cfg, client, {})
        self.assertEqual(text2, patched)

        seen_dedup = {}

        def ext_best_per_exit(proxies, records, rejected, *, prev_winners=None, decisions_out=None,
                              dedup_mode="exit_protocol", max_per_exit=1):
            seen_dedup.update(dedup_mode=dedup_mode, max_per_exit=max_per_exit)
            return list(proxies)

        rules = "[custom]\ncustom_proxy_group=Test`select`.*\nruleset=Test,[]FINAL\n"
        def checked(nodes):
            return {dedup_key(p): dict(connected=True, fixed_exit=True, country="JP", exit_ip="8.8.8.8",
                                       delay_ms=10, measured=True, score=5) for p in nodes}

        with (patch.object(pipeline, "best_per_exit", ext_best_per_exit),
              patch.object(pipeline, "fetch_subscription", ext_fetch_sub),
              patch.object(pipeline, "fetch_text_cached", AsyncMock(return_value=(rules, False))),
              patch.object(pipeline, "_write_output", AsyncMock()),
              patch.object(MihomoChecker, "check_all", side_effect=checked)):
            result = await pipeline.run_pipeline(self.cfg, pipeline.ServiceState(), manual=True)
        self.assertTrue(result["ok"], result.get("error"))
        self.assertEqual(seen_sub, dict(url="https://a.invalid/sub", allow_cache_fallback=True,
                                        sub_id="sub-1", min_nodes_override=12))
        self.assertEqual(seen_dedup, {"dedup_mode": "entry_subnet", "max_per_exit": 2})

    def test_previous_front_map_loads_latest_successful_run(self):
        recorder = DecisionRecorder(self.cfg, kind="full", mode="dual_track", run_id="20261222-100000-ok01")
        back = make_node("静态 01", 8080, protocol="http")
        front = make_node("US front", 443, protocol="vless")
        recorder.record_winner(back, {"exit_ip": "1.1.1.1", "fixed_exit": True}, front_config_id=config_id(front))
        recorder.flush({"total_in": 2, "proxies_out": 2}, ok=True)

        # A subsequent failed run must be ignored
        bad = DecisionRecorder(self.cfg, kind="full", mode="dual_track", run_id="20261222-100500-bad01")
        bad.flush({"total_in": 0}, ok=False)

        fresh = DecisionRecorder(self.cfg, kind="full", mode="dual_track")
        mapping = fresh.previous_winner_routes()
        self.assertEqual(mapping, {config_id(back): config_id(front)})


if __name__ == "__main__":
    unittest.main()
