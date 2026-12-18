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
from app.merge import dedup_key, merge_proxies
from app.names import CC_TO_CN, country_from_name, flag_for_cc, has_country_flag, normalize_name
from app.purity import MihomoChecker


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


class CountryOutput(unittest.IsolatedAsyncioTestCase):
    async def test_invalid_flags_never_replace_a_published_subscription(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "output" / "out.yaml"
            output.parent.mkdir()
            output.write_text("previous", encoding="utf-8")
            config = Config(data={**DEFAULTS, "output_path": str(output)}, path=Path(folder) / "config.json")
            for name in ("未识别", "🇿🇿", "🇯🇵 🇺🇸 冲突"):
                with self.assertRaisesRegex(FetchError, "旗帜"):
                    await pipeline._write_output(config, {"proxies": [node(name, 1)]})
            self.assertEqual(output.read_text(encoding="utf-8"), "previous")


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
        patches.enter_context(patch.object(pipeline, "fetch_text", AsyncMock(return_value=(
            "[custom]\nexclude_remarks=过期\ncustom_proxy_group=all`select`.*\nruleset=all,[]FINAL\n"))))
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

        def cloudflare(checker, proxy, exit_ip):
            events.append(("cf", proxy["name"]))
            return {"cf_measured": True}

        with patch.object(MihomoChecker, "start", start), patch.object(MihomoChecker, "stop"), \
             patch.object(MihomoChecker, "connection_batch", side_effect=connect), \
             patch.object(MihomoChecker, "check_one", side_effect=score), \
             patch.object(MihomoChecker, "check_cloudflare", cloudflare):
            report = await pipeline.run_pipeline(self.cfg, self.state)
        self.assertTrue(report["ok"], report)
        self.assertEqual(events, [
            ("connect", ["unlabeled", "JP01", "SG01", "JP offline", "SG high"]),
            ("purity", "JP01"), ("cf", "JP01"), ("purity", "SG01"), ("cf", "SG01"),
            ("purity", "SG high"), ("cf", "SG high")])
        counts = {"total_in": 11, "country_kept": 9, "country_unknown": 1,
                  "country_excluded": 2, "internal_server_kept": 8, "dedup_kept": 7,
                  "prefilter_kept": 6, "protocol_kept": 5, "connectivity_passed": 3,
                  "country_review_kept": 3, "country_review_excluded": 0,
                  "purity_measured": 3, "cloudflare_measured": 3, "purity_filter_kept": 2,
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
        self.fetch.side_effect = [[node("JP RackNerd", 1), node("专线", 2), node("未命名", 3)],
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
            return {"measured": True, "country": exits[proxy["port"]], "score": 5}

        def risk(checker, proxy, exit_ip):
            calls.append(proxy["port"])
            return {"cf_measured": True, "cf_score": 12, "cf_method": CF_SCORE_METHOD}

        with patch.object(MihomoChecker, "start", start), patch.object(MihomoChecker, "stop"), \
             patch.object(MihomoChecker, "connection_batch", side_effect=connect), \
             patch.object(MihomoChecker, "check_one", side_effect=score), \
             patch.object(MihomoChecker, "check_cloudflare", risk):
            report = await pipeline.run_pipeline(self.cfg, self.state)
        self.assertTrue(report["ok"], report)
        self.assertEqual(calls, [3, 443, 4])
        self.assertEqual(report["country_recovered"], 2)
        self.assertEqual(report["country_corrected"], 1)
        self.assertEqual(report["country_unresolved"], 1)
        self.assertEqual(report["country_not_selected"], 1)
        self.assertEqual(report["country_review_kept"], 3)
        self.assertEqual(report["cloudflare_unmeasured"], 0)
        self.assertEqual(len(report["front_candidates"]), 2)
        doc = self.write.await_args.args[1]
        published = {proxy["port"]: proxy for proxy in doc["proxies"]}
        self.assertEqual(set(published), {3, 443, 4})
        self.assertIn("🇸🇬 新加坡 未命名", published[3]["name"])
        front = published[443]["name"]
        self.assertIn("5%-12 【本轮前置-1】 🇯🇵 日本 自定义检测前置", front)
        self.assertNotIn("美国", front)
        self.assertEqual(published[4]["dialer-proxy"], front)
        self.assertEqual(report["tested_chains"], [{"node": published[4]["name"], "front": front}])
        groups = {group["name"]: group["proxies"] for group in doc["proxy-groups"]}
        self.assertEqual(groups[report["dialer_front_group"]], [front])
        self.assertCountEqual(groups["all"], [published[3]["name"], front])
        self.assertEqual(groups["🎯 链式代理后置分组"], [published[4]["name"]])
        self.assertTrue(all(has_country_flag(proxy["name"]) for proxy in doc["proxies"]))

    async def test_disabled_purity_uses_recognizable_names_only_even_without_allowlist(self):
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
        self.assertEqual([country_from_name(proxy["name"]) for proxy in nodes], ["JP", "HK", "KR"])
        self.assertTrue(all(has_country_flag(proxy["name"]) for proxy in nodes))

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

    def test_score_retry_only_reuses_location_for_same_exit(self):
        checker = MihomoChecker(self.cfg)
        for last_ip, expected in (("1.1.1.1", "JP"), ("8.8.8.8", None)):
            responses = [{"ip": "1.1.1.1", "countryCode": "JP"}, {"ip": last_ip, "fraudScore": 7}]
            replies = [httpx.Response(200, request=httpx.Request("GET", checker.info_url), json=body)
                       for body in responses]
            with patch.object(checker, "_select"), patch.object(checker, "_info_once", side_effect=replies):
                record = checker.check_one(node("专线", 1))
            self.assertEqual(record["country"], expected)
            self.assertEqual(record["score"], 7)

    async def test_renamed_keyword_exclusion_removes_dependent_backend(self):
        front, backend = node("入口", 1), node("JP-静态1", 2)
        self.fetch.side_effect = [[front], [backend]]
        records = {
            dedup_key(front): {"connected": True, "measured": True, "country": "SG", "score": 2, 'fixed_exit': True, 'exit_ip': '8.8.4.4'},
            dedup_key(backend): {"connected": True, "measured": True, "country": "JP", "score": 3, 'fixed_exit': True, 'exit_ip': '8.8.8.8',
                                 "front_key": dedup_key(front)},
        }
        ini = "[custom]\nexclude_remarks=新加坡\ncustom_proxy_group=all`select`.*\nruleset=all,[]FINAL\n"
        with patch.object(pipeline, "fetch_text", AsyncMock(return_value=ini)), \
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
