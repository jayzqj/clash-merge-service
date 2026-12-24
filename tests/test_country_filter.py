import copy
import json
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import httpx
import yaml

from app import pipeline
from app.config import Config, DEFAULTS
from app.fetcher import FetchError
from app.ippure import CF_SCORE_METHOD
from app.merge import dedup_key, filter_by_country, merge_proxies
from app.names import (
    CC_TO_CN,
    countries_in_name,
    country_from_name,
    flag_for_cc,
    has_country_flag,
    initial_country_decision,
    normalize_name,
    resolved_country,
)
from app.purity import MihomoChecker, build_mihomo_config


def node(name, port, protocol="vless"):
    return {"name": name, "type": protocol, "server": "8.8.4.4", "port": port}


class CountryNames(unittest.TestCase):
    def test_mainland_display_and_exit_correction(self):
        for name in ('中国 - 深圳', 'China-深圳', '中国大陆 深圳'):
            self.assertEqual(normalize_name(name), '🇨🇳 中国大陆 深圳')
        self.assertEqual(normalize_name('China-01', 'JP'), '🇯🇵 日本 01')

    def test_country_labels_codes_and_flags(self):
        for code, label in CC_TO_CN.items():
            for name in (label, f"[{code.lower()}01]", f"5% {flag_for_cc(code)} 专线"):
                with self.subTest(name=name):
                    self.assertEqual(country_from_name(name), code)

    def test_aliases_boundaries_and_flag_priority(self):
        for name, expected in (
            ('中国 - 深圳', 'CN'), ('China-Guangdong', 'CN'), ('CN01', 'CN'), ('中國大陸', 'CN'),
            ('中国香港', 'HK'), ('中国 - 台湾', 'TW'), ('中国澳门', 'MO'), ('China-Hong Kong', 'HK'),
            ('中国移动 日本', 'JP'), ('example.cn', None), ('🇭🇰 中国', 'HK'),
            ("🇯🇵 美国中转", "JP"), ("US-静态31「梅萨」", "US"), ("USA 2", "US"),
            ("Los Angeles", "US"), ("韓國", "KR"), ("首尔02", "KR"), ("Seoul", "KR"),
            ("Tokyo", "JP"), ("大阪 1", "JP"), ("狮城", "SG"), ("Singapore01", "SG"),
            ("Hong-Kong", "HK"), ("HKG2", "HK"), ("台灣", "TW"), ("台北", "TW"),
            ("Taiwan", "TW"), ("印度尼西亚", "ID"), ("network bonus", None),
            ("Business Plus", None), ("racknerd", None), ("", None),
        ):
            with self.subTest(name=name):
                self.assertEqual(country_from_name(name), expected)

    def test_unrestricted_merge_prefers_known_duplicate_but_keeps_unknowns_for_review(self):
        nodes = [node("unlabeled", 1), node("日本", 1), node("香港", 2), node("unlabeled", 3)]
        merged, stats = merge_proxies([("fixture", nodes)])
        self.assertEqual(merged, nodes[1:])
        self.assertEqual(stats["country_kept"], 4)
        self.assertEqual(stats["country_excluded"], 0)
        self.assertEqual(stats["dedup_kept"], 3)

    def test_exit_country_replaces_stale_labels_and_flags(self):
        for name in ("🇺🇸 美国 racknerd", "🇺🇸 🇯🇵 US-racknerd", "Los-Angeles racknerd",
                     "🇯🇵 美国 racknerd", "🇿🇿 racknerd", "racknerd"):
            with self.subTest(name=name):
                renamed = normalize_name(name, " jp ")
                self.assertTrue(has_country_flag(renamed))
                self.assertIn("🇯🇵 日本", renamed)
                self.assertIn("racknerd", renamed)
                self.assertNotRegex(renamed, "美国|🇺🇸|US|Los-Angeles")
                self.assertEqual(normalize_name(renamed, "JP"), renamed)
        self.assertEqual(normalize_name("5% US-静态42🇺🇸「梅萨」 8.8.4.4", "SG"),
                         "🇸🇬 新加坡 静态42 8.8.4.4")
        self.assertTrue(normalize_name("Tokyo01").startswith("🇯🇵"))
        self.assertEqual(country_from_name(normalize_name("未标注", "MO")), "MO")
        self.assertFalse(has_country_flag(normalize_name("未知", "ZZ")))
        self.assertFalse(has_country_flag("🇯🇵🇸🇬"))

    def test_exit_display_removes_transit_locations_and_keeps_group_terms(self):
        for name, rest in (
            ("🇯🇵 日本 → 香港", ""),
            ("HK -> JP", ""),
            ("港美专线", "专线"),
            ("香港 → 美", ""),
            ("🇯🇵 日本 香港 Tokyo03 家宽 2x", "03 家宽 2x"),
            ("🇺🇸🇭🇰 [HK01] ⇒ Hong Kong / 日本 Osaka02", "[01] / 02"),
            ("🇯🇵 日本 美国 洛杉矶 RackNerd · VIP-01", "RackNerd · VIP-01"),
            ("沪日 IEPL CN2 GIA 0.5倍", "IEPL CN2 GIA 0.5倍"),
            ("中国移动 香港 01", "中国移动 01"),
            ("中国大陆 => SG07 IPLC 家宽", "07 IPLC 家宽"),
            ("5% US-静态42🇺🇸「梅萨」 RackNerd 家宽 8.8.4.4", "静态42 RackNerd 家宽 8.8.4.4"),
            ("Built-in No.1 ID:42 5th", "Built-in No.1 ID:42 5th"),
        ):
            with self.subTest(name=name):
                renamed = normalize_name(name, "JP")
                self.assertEqual(renamed, f"🇯🇵 日本 {rest}".rstrip())
                self.assertEqual(normalize_name(renamed, "JP"), renamed)

    def test_exit_display_can_be_relabelled_and_keeps_unmeasured_names(self):
        route = "🇯🇵 日本 → 香港"
        self.assertEqual(normalize_name(route), route)
        self.assertEqual(normalize_name(route, "ZZ"), route)
        for code in ("CN", "MO", "JP"):
            with self.subTest(code=code):
                renamed = normalize_name("HK -> JP 家宽 03", code)
                self.assertEqual(normalize_name(renamed, code), renamed)
                self.assertEqual(normalize_name(renamed, "US"), "🇺🇸 美国 家宽 03")

    def test_mainland_fallback_and_tight_code_boundaries(self):
        for name, expected in (
            ("大陆优化 SG01", "SG"),
            ("大陆直连 Tokyo", "JP"),
            ("中国大陆优化 SG01", "SG"),
            ("中国大陆 深圳", "CN"),
            ("中國大陸", "CN"),
            ("大陆 深圳", "CN"),
            ("No.1 专线", None),
            ("NO.1 专线", None),
            ("5th 专线", None),
            ("My-VIP-01", None),
            ("ID:1024", None),
            ("ID#8", None),
            ("ID=42", None),
            ("Built-in", None),
            ("VIP (in)", None),
            ("Try it", None),
            ("at 100M", None),
            ("[no01]", "NO"),
            ("[in01]", "IN"),
            ("jp01", "JP"),
            ("NO-01", "NO"),
            ("ID-01", "ID"),
        ):
            with self.subTest(name=name):
                self.assertEqual(country_from_name(name), expected)
        self.assertEqual(normalize_name("大陆 深圳"), "🇨🇳 中国大陆 深圳")
        self.assertEqual(normalize_name("中國大陸 深圳"), "🇨🇳 中国大陆 深圳")

    def test_transit_review_requires_exit_country(self):
        self.assertEqual(initial_country_decision("入口 → US", {"US"}), (True, None))
        self.assertEqual(initial_country_decision("香港 → 美", {"US"}), (True, None))
        self.assertEqual(initial_country_decision("港 → 美", {"JP"}), (False, "HK"))
        routes = [node(name, i) for i, name in enumerate(
            ("HK -> US", "US → HK", "US ⇒ 家宽", "🇺🇸🇯🇵", "US"), 1)]
        merged, _ = merge_proxies([("fixture", routes)], included_countries={"US"})
        records = {dedup_key(proxy): {"country": code}
                   for proxy, code in zip(routes, ("US", "HK", None, "ZZ"))}
        kept, stats = filter_by_country(merged, records, {"US"})
        self.assertEqual(kept, [routes[0], routes[4]])
        self.assertEqual(stats["country_not_selected"], 1)
        self.assertEqual(stats["country_unresolved"], 2)

    def test_explicit_exit_requirement_overrides_single_country_label(self):
        record = {"requires_exit_country": True, "country": "ZZ"}
        self.assertIsNone(resolved_country("US", record))
        record["country"] = "JP"
        self.assertEqual(resolved_country("US", record), "JP")
        self.assertEqual(resolved_country("HK → US", record), "JP")

    def test_multi_country_and_directional_initial_country_decision(self):
        self.assertEqual(countries_in_name("🇭🇰->🇺🇸 家宽落地"), ["HK", "US"])
        self.assertEqual(countries_in_name("HK -> US"), ["HK", "US"])
        self.assertEqual(countries_in_name("港美专线"), ["HK", "US"])
        self.assertEqual(countries_in_name("沪日 IEPL"), ["CN", "JP"])
        self.assertEqual(countries_in_name("大陆优化 SG01"), ["SG"])
        self.assertEqual(countries_in_name("中国移动 日本"), ["JP"])
        self.assertEqual(countries_in_name("大陆 -> SG01"), ["CN", "SG"])

        # Multi-country / transit routes overlapping included countries are kept for exit verification.
        self.assertEqual(initial_country_decision("🇭🇰->🇺🇸 家宽落地", {"US"}), (True, None))
        self.assertEqual(initial_country_decision("HK -> US", {"US"}), (True, None))
        self.assertEqual(initial_country_decision("港美专线", {"US"}), (True, None))
        self.assertEqual(initial_country_decision("沪日 IEPL", {"JP"}), (True, None))
        self.assertEqual(initial_country_decision("HK -> 家宽落地", {"US"}), (True, None))

        # Single matching country stays directly tagged; unrelated routes are still rejected.
        self.assertEqual(initial_country_decision("大陆优化 SG01", {"SG"}), (True, "SG"))
        self.assertEqual(initial_country_decision("大陆直连 Tokyo", {"JP"}), (True, "JP"))
        self.assertEqual(initial_country_decision("🇬🇧->🇩🇪", {"US"}), (False, "GB"))
        self.assertEqual(initial_country_decision("香港", {"US"}), (False, "HK"))
        self.assertEqual(initial_country_decision("港美专线", {"JP"}), (False, "HK"))

        # Unrestricted included set keeps country_from_name result.
        self.assertEqual(initial_country_decision("🇭🇰->🇺🇸 家宽落地", set()), (True, "HK"))

        # Verify merge_proxies keeps transit/false-positive-prone nodes without early rejection.
        nodes = [
            node("大陆优化 SG01", 1),
            node("🇭🇰->🇺🇸 家宽落地", 2),
            node("港美专线", 3),
            node("No.1 专线", 4),
            node("5th 专线", 5),
            node("Built-in", 6),
            node("🇬🇧->🇩🇪", 7),
            node("香港", 8),
        ]
        merged, stats = merge_proxies([("fixture", nodes)], included_countries={"US", "SG"})
        self.assertEqual([n["port"] for n in merged], [1, 2, 3, 4, 5, 6])
        self.assertEqual(stats["country_excluded"], 2)
        self.assertEqual(stats["country_unknown"], 5)
        self.assertEqual(stats["country_kept"], 6)


class CountryOutput(unittest.IsolatedAsyncioTestCase):
    async def test_invalid_flags_never_replace_a_published_subscription(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "output" / "out.yaml"
            output.parent.mkdir()
            output.write_text("previous", encoding="utf-8")
            config = Config(data={**DEFAULTS, "output_path": str(output)}, path=Path(folder) / "config.json")
            for name in ("未识别", "🇿🇿", "🇯🇵 🇺🇸 冲突", "🌐", "出口未知", "🌐 出口未知假",
                         "冒用 🌐 出口未知", "🌐 出口未知 🇿🇿", "🇯🇵 🌐 出口未知", "🌐 出口未知 🇯🇵 🇺🇸"):
                with self.assertRaisesRegex(FetchError, "旗帜"):
                    await pipeline._write_output(config, {"proxies": [node(name, 1)]})
            self.assertEqual(output.read_text(encoding="utf-8"), "previous")
            neutral = "5% 【本轮前置-1】 🌐 出口未知 🔄 线路01 8.8.4.4"
            with patch.object(pipeline, "run_process", return_value=Mock(returncode=0)):
                await pipeline._write_output(config, {"proxies": [node(neutral, 1)]})
            self.assertEqual(yaml.safe_load(output.read_text("utf8"))["proxies"][0]["name"], neutral)


class CountryPipeline(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "output").mkdir()
        data = copy.deepcopy(DEFAULTS)
        data.update(notify_enabled=False, execution_start="00:00", execution_end="23:59",
                    output_path=str(self.root / "output" / "out.yaml"),
                    included_countries=["JP", "SG"], excluded_protocols=["ss"],
                    purity_filter_enabled=True, purity_threshold=15,
                    subscriptions=[{"id": "first", "url": "https://first.invalid/sub"},
                                   {"id": "second", "url": "https://second.invalid/sub"}])
        self.cfg = Config(data=data, path=self.root / "config.json")
        self.state = pipeline.ServiceState()
        self.fetch = AsyncMock()
        self.write = AsyncMock()
        patches = ExitStack()
        self.addCleanup(patches.close)
        patches.enter_context(patch.object(pipeline, "fetch_subscription", self.fetch))
        patches.enter_context(patch('app.purity.sample_exit', side_effect=lambda worker, proxy:
                                    [[f"8.8.4.{proxy['port'] % 250}"] * 3] * 2))
        patches.enter_context(patch.object(MihomoChecker, "_exit_trace", return_value=(None, None)))
        ini = "[custom]\nexclude_remarks=过期\ncustom_proxy_group=all`select`.*\nruleset=all,[]FINAL\n"
        patches.enter_context(patch.object(pipeline, "fetch_text_cached", AsyncMock(return_value=(ini, False))))
        patches.enter_context(patch.object(pipeline, "_write_output", self.write))

    async def test_finish_during_scoring_only_publishes_completed_nodes(self):
        self.cfg.data.update(purity_workers=1)
        self.fetch.side_effect = [[node("日本", port) for port in range(1, 5)], [node("静态日本", 5)]]
        scored = []

        def start(checker, proxies):
            checker.proc = Mock()
            checker.proc.poll.return_value = None
            return True

        def score(checker, worker, proxy, record):
            progress = self.state.progress
            scored.append(proxy["port"])
            if len(scored) == 1:
                self.assertFalse(progress.request_finish(progress.run_id))
            if len(scored) == 2:
                self.assertEqual(progress.snapshot()["remaining_nodes"], 4)
                self.assertFalse(progress.request_finish("previous"))
                self.assertTrue(progress.request_finish(progress.run_id))
                self.assertFalse(progress.request_finish(progress.run_id))
            record.update(country="JP", measured=True, score=5)

        with patch.object(MihomoChecker, "start", start), patch.object(MihomoChecker, "stop"), \
             patch.object(MihomoChecker, "connection_batch", side_effect=lambda nodes: {proxy["name"]: 5 for proxy in nodes}), \
             patch.object(MihomoChecker, "_score_connected", score):
            report = await pipeline.run_pipeline(self.cfg, self.state)
        self.assertTrue(report["ok"], report)
        self.assertTrue(report["early_finish"])
        self.assertEqual(report["skipped_nodes"], 3)
        self.assertEqual(report["connectivity_excluded"], 0)
        self.assertEqual(len(scored), 2)
        self.assertCountEqual([proxy["port"] for proxy in self.write.await_args.args[1]["proxies"]], scored)

    def test_early_finish_never_publishes_empty_output(self):
        with self.assertRaises(FetchError):
            pipeline._guard_output(self.cfg, {"proxies": []}, {"early_finish": True, "purity_filter_excluded": 1})

    async def test_counts_and_only_surviving_nodes_are_probed_and_scored(self):
        self.fetch.side_effect = [
            [node("美国", 1), node("unlabeled", 2), node("JP01", 1), node("台湾", 3),
             node("日本-过期", 4), node("🇯🇵 02", 5, "ss")],
            [node("Tokyo", 1), node("SG01", 6), node("JP offline", 7),
             dict(node("JP local", 8), server="127.0.0.1"), node("SG high", 9)],
        ]
        events = []

        def start(checker, proxies):
            checker.proc = Mock()
            checker.proc.poll.return_value = None
            return True

        def connect(proxies):
            events.append(("connect", [proxy["name"] for proxy in proxies]))
            return {"JP01": 12, "SG01": 13, "SG high": 14}

        def score(proxy, **kwargs):
            events.append(("purity", proxy["name"]))
            return {"measured": True, "score": 80 if proxy["port"] == 9 else 5}

        with patch.object(MihomoChecker, "start", start), patch.object(MihomoChecker, "stop"), \
             patch.object(MihomoChecker, "connection_batch", side_effect=connect), \
             patch.object(MihomoChecker, "check_one", side_effect=score):
            report = await pipeline.run_pipeline(self.cfg, self.state)
        self.assertTrue(report["ok"], report)
        self.assertEqual(events, [
            ("connect", ["unlabeled", "JP01", "SG01", "JP offline", "SG high"]),
            ("purity", "JP01"), ("purity", "SG01"), ("purity", "SG high")])
        counts = {"total_in": 11, "country_kept": 9, "country_unknown": 1,
                  "country_excluded": 2, "internal_server_kept": 8, "dedup_kept": 7,
                  "prefilter_kept": 6, "protocol_kept": 5, "connectivity_passed": 3,
                  "country_review_kept": 3, "country_review_excluded": 0,
                  "purity_measured": 3, "purity_filter_kept": 2,
                  "chain_dependency_kept": 2, "proxies_out": 2}
        saved = json.loads((self.root / "state.json").read_text(encoding="utf-8"))["last_run"]
        self.assertEqual({key: saved[key] for key in counts}, counts)
        self.assertEqual(saved["included_countries"], ["JP", "SG"])
        self.assertEqual([proxy["port"] for proxy in self.write.await_args.args[1]["proxies"]], [1, 6])

    async def test_empty_selection_result_and_custom_front_cannot_bypass_filter(self):
        Path(self.cfg.output_path).write_text(yaml.safe_dump({"proxies": [node("old", 1)] * 30}))
        self.cfg.data.update(check_front_enabled=True, check_front=node("美国", 443))
        self.fetch.side_effect = [[node("香港", port) for port in range(30)], [node("unknown", 31)]]
        def records(proxies):
            self.assertEqual([proxy["port"] for proxy in proxies], [31, 443])
            return {dedup_key(proxy): {"connected": True, "measured": True, "score": 1, 'fixed_exit': True, 'exit_ip': '8.8.4.4',
                                       "country": "US" if proxy["port"] == 443 else "ZZ"}
                    for proxy in proxies}

        with patch.object(MihomoChecker, "check_all", side_effect=records):
            report = await pipeline.run_pipeline(self.cfg, self.state)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["country_kept"], 1)
        self.assertEqual(report["country_review_kept"], 0)
        self.assertEqual(report["country_unresolved"], 1)
        self.assertEqual(report["country_not_selected"], 1)
        self.assertEqual(report["custom_front_country_excluded"], 1)
        self.assertEqual(report["protocol_kept"], 2)
        self.assertEqual(self.write.await_args.args[1]["proxies"], [])

    async def test_exit_review_before_cf_and_front_selection_with_renamed_chain(self):
        self.cfg.data.update(check_front_enabled=True, check_front=node("美国入口", 443), purity_workers=1)
        self.fetch.side_effect = [[node("JP 普通线路", 1), node("专线", 2), node("未命名", 3)],
                                  [node("静态线路", 4, "http"), node("美国", 5)]]
        exits = {1: "US", 2: "", 3: "sg", 4: "JP", 443: "JP"}
        calls = []

        def start(checker, proxies):
            checker.proc = Mock()
            checker.proc.poll.return_value = None
            if checker.check_front:
                self.assertEqual(checker.check_front["port"], 443)
            return True

        def connect(proxies):
            return {proxy["name"]: 1 if proxy["port"] == 443 else 12 for proxy in proxies}

        def score(proxy, **kwargs):
            calls.append(proxy["port"])
            return {"measured": True, "country": exits[proxy["port"]], "score": 5}

        with patch.object(MihomoChecker, "start", start), patch.object(MihomoChecker, "stop"), \
             patch.object(MihomoChecker, "connection_batch", side_effect=connect), \
             patch.object(MihomoChecker, "check_one", side_effect=score):
            report = await pipeline.run_pipeline(self.cfg, self.state)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["country_recovered"], 2)
        self.assertEqual(report["country_corrected"], 1)
        self.assertEqual(report["country_unresolved"], 1)
        self.assertEqual(report["country_not_selected"], 1)
        self.assertEqual(report["country_review_kept"], 3)
        self.assertEqual(len(report["front_candidates"]), 2)
        doc = self.write.await_args.args[1]
        published = {proxy["port"]: proxy for proxy in doc["proxies"]}
        self.assertEqual(set(published), {3, 443, 4})
        self.assertIn("🇸🇬 新加坡 未命名", published[3]["name"])
        front = published[443]["name"]
        self.assertIn("5% 【本轮前置-1】 🇯🇵 日本 自定义检测前置", front)
        self.assertNotIn("美国", front)
        self.assertEqual(published[4]["dialer-proxy"], front)
        self.assertEqual(report["tested_chains"], [{"node": published[4]["name"], "front": front}])
        groups = {group["name"]: group["proxies"] for group in doc["proxy-groups"]}
        self.assertEqual(groups[report["dialer_front_group"]], [front])
        self.assertCountEqual(groups["all"], [published[3]["name"], front])
        self.assertEqual(groups["🎯 链式代理后置分组"], [published[4]["name"]])
        self.assertTrue(all(has_country_flag(proxy["name"]) for proxy in doc["proxies"]))

    async def test_optional_exit_keeps_nodes_without_advertising_stale_country_or_address(self):
        self.cfg.data.update(exit_verification="optional", purity_filter_enabled=False, exit_dedup_enabled=False)
        first = node("🇯🇵 日本 家宽 2x 8.8.8.8", 1)
        second = node("新加坡 家宽 2x 2606:4700::1", 2)
        dynamic = node("日本 CN2 GIA 03 1.1.1.1", 3)
        self.fetch.side_effect = [[first, second], [dynamic]]
        records = {
            dedup_key(first): {"connected": True, "exit_unverified": True, "country": "JP"},
            dedup_key(second): {"connected": True, "exit_unverified": True},
            dedup_key(dynamic): {"connected": True, "dynamic_exit_passed": True, "exit_rotation": "subnet",
                                 "exit_ip": "8.8.4.4", "measured": True, "score": 5},
        }
        with patch.object(MihomoChecker, "check_all", return_value=records):
            report = await pipeline.run_pipeline(self.cfg, self.state)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["exit_unverified_count"], 2)
        doc = self.write.await_args.args[1]
        names = {p["name"] for p in doc["proxies"]}
        self.assertEqual(names, {"🌐 出口未知 家宽 2x", "🌐 出口未知 家宽 2x (2)",
                                 "5% 🌐 出口未知 🔄 CN2 GIA 03 8.8.4.4"})
        Path(self.cfg.output_path).write_text(yaml.safe_dump(doc, allow_unicode=True), encoding="utf8")
        with patch.object(pipeline, "published_scores", return_value={
                dedup_key(first): {}, dedup_key(second): {},
                dedup_key(dynamic): {"country": "JP", "score": 5}}):
            reapplied = await pipeline.reapply_rules(self.cfg, self.state)
        self.assertTrue(reapplied["ok"], reapplied)
        self.assertEqual({p["name"] for p in self.write.await_args.args[1]["proxies"]}, names)

    async def test_disabled_purity_keeps_screened_nodes_without_claiming_a_country(self):
        self.cfg.data.update(included_countries=[], purity_enabled=False, purity_filter_enabled=False,
                             check_front_enabled=True, check_front=node("Seoul", 443))
        self.fetch.side_effect = [[node("未知", 1), node("Tokyo", 2)], [node("HK01", 3)]]
        checker = MihomoChecker(self.cfg)

        def records(proxies):
            return {dedup_key(proxy): {"connected": True, **checker.check_one(proxy), 'fixed_exit': True,
                    'exit_ip': f"8.8.4.{proxy['port'] % 250}"} for proxy in proxies}

        with patch.object(checker, "_info_once") as info, patch.object(MihomoChecker, "check_all", side_effect=records):
            report = await pipeline.run_pipeline(self.cfg, self.state)
        info.assert_not_called()
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["country_unresolved"], 1)
        nodes = self.write.await_args.args[1]["proxies"]
        self.assertEqual([p["port"] for p in nodes], [2, 3, 443])
        self.assertEqual([p["name"] for p in nodes], [
            "🌐 出口未知 8.8.4.2", "🌐 出口未知 01 8.8.4.3", "🌐 出口未知 自定义检测前置 8.8.4.193"])

    async def test_valid_exit_without_a_score_can_recover_country(self):
        self.cfg.data["purity_filter_enabled"] = False
        proxy = node("专线", 1)
        self.fetch.side_effect = [[proxy], []]
        checker = MihomoChecker(self.cfg)
        response = httpx.Response(200, request=httpx.Request("GET", checker.info_url),
                                  json={"countryCode": " jp ", "ip": "1.1.1.1", "fraudScore": None})
        with patch.object(checker, "_select"), patch.object(checker, "_info_once", return_value=response):
            record = checker.check_one(proxy)
        self.assertFalse(record["measured"])
        self.assertIsNone(record["score"])
        with patch.object(MihomoChecker, "check_all", return_value={dedup_key(proxy): {**record, "connected": True, 'fixed_exit': True}}):
            report = await pipeline.run_pipeline(self.cfg, self.state)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["country_recovered"], 1)
        self.assertEqual(self.write.await_args.args[1]["proxies"][0]["name"], "🇯🇵 日本 专线 1.1.1.1")

    def test_missing_score_returns_partial_attributes_without_throwing(self):
        checker = MihomoChecker(self.cfg)
        response = httpx.Response(
            200,
            request=httpx.Request("GET", checker.info_url),
            json={"ip": "1.1.1.1", "countryCode": "JP"},
        )
        with patch.object(checker, "_select"), patch.object(checker, "_info_once", return_value=response) as mock_get:
            record = checker.check_one(node("专线", 1))
        self.assertEqual(mock_get.call_count, 1)
        self.assertFalse(record["measured"])
        self.assertIsNone(record["score"])
        self.assertEqual(record["country"], "JP")
        self.assertEqual(record["attr_status"], "partial")

    def test_domain_backend_uses_original_key_before_ipv4_preference(self):
        backend = dict(node("出口", 443), server="gateway.invalid")
        keys = {dedup_key(backend)}
        with self.assertRaisesRegex(ValueError, "前置"):
            build_mihomo_config([backend], None, 1, 2, backend_keys=keys)
        doc = build_mihomo_config([backend], "入口", 1, 2, backend_keys=keys)
        self.assertEqual(doc["proxies"][0]["ip-version"], "ipv4-prefer")
        self.assertEqual(doc["proxies"][0]["dialer-proxy"], "入口")
        self.assertEqual(keys, {dedup_key(backend)})

    async def test_custom_and_source_backends_keep_only_their_measured_front(self):
        self.cfg.data.update(backend_keywords=["住宅", "日本"], exit_dedup_enabled=True)
        self.cfg.data["subscriptions"][1]["backend"] = True
        front, loser = node("入口", 1), node("备用", 2)
        custom = node("住宅", 3)
        source = dict(node("出口", 4), server="gateway.invalid")
        orphan = node("失效", 5)
        self.fetch.side_effect = [[front, loser, custom, dict(source, name="别名")], [source, orphan]]
        records = {}
        for p, ip, target in [(front, 1, None), (loser, 1, None), (custom, 3, front),
                              (source, 4, front), (orphan, 5, loser)]:
            records[dedup_key(p)] = {
                "connected": True, "measured": True, "country": "JP", "score": p["port"],
                "fixed_exit": True, "exit_ip": f"8.8.8.{ip}", "delay_ms": p["port"] * 50,
                "front_key": dedup_key(target) if target else None,
            }
        with patch.object(MihomoChecker, "check_all", return_value=records):
            report = await pipeline.run_pipeline(self.cfg, self.state)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["chain_final_excluded"], 1)
        doc = self.write.await_args.args[1]
        nodes = {p["port"]: p for p in doc["proxies"]}
        self.assertEqual(set(nodes), {1, 3, 4})
        name = nodes[1]["name"]
        self.assertIn("【本轮前置-2】", name)
        self.assertNotIn("dialer-proxy", nodes[1])
        for port in (3, 4):
            self.assertEqual(nodes[port]["dialer-proxy"], name)
        self.assertEqual(pipeline.published_fronts(doc, backend_keywords=(), backend_keys={
            dedup_key(custom), dedup_key(source)}), [name])
        Path(self.cfg.output_path).write_text(yaml.safe_dump(doc, allow_unicode=True), encoding="utf-8")
        reapplied = await pipeline.reapply_rules(self.cfg, self.state)
        self.assertTrue(reapplied["ok"], reapplied)
        updated = {p["port"]: p for p in self.write.await_args.args[1]["proxies"]}
        for port in (3, 4):
            self.assertEqual(updated[port]["dialer-proxy"], updated[1]["name"])

    async def test_renamed_keyword_exclusion_removes_dependent_backend(self):
        front, backend = node("入口", 1), node("JP-静态1", 2)
        self.fetch.side_effect = [[front], [backend]]
        records = {
            dedup_key(front): {"connected": True, "measured": True, "country": "SG", "score": 2, 'fixed_exit': True, 'exit_ip': '8.8.4.4'},
            dedup_key(backend): {"connected": True, "measured": True, "country": "JP", "score": 3, 'fixed_exit': True, 'exit_ip': '8.8.8.8',
                                 "front_key": dedup_key(front)},
        }
        ini = "[custom]\nexclude_remarks=新加坡\ncustom_proxy_group=all`select`.*\nruleset=all,[]FINAL\n"
        with patch.object(pipeline, "fetch_text_cached", AsyncMock(return_value=(ini, False))), \
             patch.object(MihomoChecker, "check_all", return_value=records):
            report = await pipeline.run_pipeline(self.cfg, self.state)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["renamed_keyword_excluded"], 1)
        self.assertEqual(report["chain_dependency_excluded"], 1)
        self.assertEqual(self.write.await_args.args[1]["proxies"], [])

    async def test_matching_custom_front_is_counted_separately(self):
        self.cfg.data.update(check_front_enabled=True, check_front=node("东京入口", 443))
        self.fetch.side_effect = [[node("US", 1)], [node("HK", 2)]]
        records = {dedup_key(self.cfg.check_front): {"connected": True, "measured": True, "score": 5, 'fixed_exit': True, 'exit_ip': '8.8.4.4'}}
        with patch.object(MihomoChecker, "check_all", return_value=records):
            report = await pipeline.run_pipeline(self.cfg, self.state)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["total_in"], 2)
        self.assertEqual(report["prefilter_kept"], 0)
        self.assertEqual(report["custom_front_added"], 1)
        self.assertEqual(report["protocol_input"], 1)
        self.assertEqual(report["proxies_out"], 1)

    async def test_invalid_file_setting_fails_before_replacing_output(self):
        self.cfg.data["included_countries"] = ["ZZ"]
        report = await pipeline.run_pipeline(self.cfg, self.state)
        self.assertFalse(report["ok"])
        self.assertEqual(report["failed_step"], "country-filter")
        self.fetch.assert_not_called()
        self.write.assert_not_called()
