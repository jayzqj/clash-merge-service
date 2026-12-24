"""RackNerd fronts are tried in protocol order and only successful chains are marked."""
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import yaml

from app import pipeline
from app.config import Config, DEFAULTS
from app.connectivity import ensure_ipv6_entries, filter_connected
from app.converter import _matching_nodes, apply_exclude, build_proxy_groups, parse_ini
from app.dialer import front_group_from_ini, is_backend
from app.groups import fill_current_front_groups
from app.merge import config_id, dedup_key
from app.names import FRONT_MARKER, parse_score
from app.output_names import append_ipv4_names
from app.purity import MihomoChecker, build_mihomo_config


def node(name, port, protocol="vless"):
    return {"name": name, "type": protocol, "server": "8.8.4.4", "port": port}


class ConfigFixture:
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        data = copy.deepcopy(DEFAULTS)
        data.update(mihomo_workdir=str(self.root), notify_enabled=False,
                    execution_start="00:00", execution_end="23:59",
                    output_path=str(self.root / "output" / "out.yaml"),
                    subscriptions=[{"id": "test", "url": "https://example.invalid/sub"}])
        self.cfg = Config(data=data, path=self.root / "config.json")


class FrontPriorityTests(ConfigFixture, unittest.TestCase):
    def test_keyword_scope_never_falls_back_outside_matches(self):
        self.cfg.data.update(front_scope="keyword", front_keywords=["RaCkNeRd", "自建"])
        matched = [node("tu5-RACKNERD", 443, "tuic"), node("自建二", 444)]
        ordinary = node("US", 1)
        back = node("后置", 80, "http")
        checker, records, calls = self.run_check(matched + [ordinary], [back], lambda proxy, front: False)
        self.assertEqual([front for _, front in calls], [None, *matched])
        self.assertFalse(records[dedup_key(back)]["connected"])
        self.assertTrue(records[dedup_key(ordinary)]["connected"])
        self.assertEqual(checker.summary["backend_fronts_tried"], 2)

    def test_country_scope_uses_measured_country_and_fails_closed(self):
        self.cfg.data.update(front_scope="country", front_countries=["JP"])
        fronts = [node("JP RackNerd", 443), node("US", 444)]
        back = node("后置", 80, "http")
        checker, _, calls = self.run_check(fronts, [back], lambda proxy, front: True)
        self.assertEqual(checker.summary["front_candidates"], [])
        self.assertEqual(calls, [(fronts, None)])
        checker, _, calls = self.run_check(fronts, [back], lambda proxy, front: True,
            {dedup_key(fronts[1]): {"connected": True, "country": "JP"}})
        self.assertEqual(checker.summary["front_candidates"], ["US"])
        self.assertEqual(calls[-1], ([back], fronts[1]))

    def test_front_scope_requires_nonempty_valid_selection(self):
        for scope in ("country", "keyword", "invalid"):
            self.cfg.data.update(front_scope=scope)
            self.assertTrue(any("前置" in error for error in self.cfg.validate()))

    def run_check(self, fronts, backends, winner, direct_overrides=None):
        calls = []

        def stage(nodes, front=None):
            calls.append((list(nodes), front))
            if front is None:
                records = {dedup_key(p): {
                    "connected": True, "measured": False,
                    "connectivity_skipped": self.cfg.skips_connectivity(p),
                    "delay_ms": None if self.cfg.skips_connectivity(p) else p["port"],
                    "country": "US",
                } for p in nodes}
                records.update(direct_overrides or {})
                return records
            return {dedup_key(p): {"connected": winner(p, front), "measured": False,
                                   "front_key": dedup_key(front)} for p in nodes}

        checker = MihomoChecker(self.cfg)
        with patch.object(checker, "_run_stage", side_effect=stage):
            records = checker.check_all(fronts + backends)
        return checker, records, calls

    def test_http_only_runs_behind_a_front_even_with_keyword_exemption_and_tls(self):
        preferred = node("racknerd", 443, "tuic")
        fallback = node("US", 8443)
        backends = [node("日本", 80, "http"), dict(node("racknerd", 8080, "HTTP"), tls=True)]
        checker, records, calls = self.run_check([preferred, fallback], backends,
                                                 lambda proxy, front: front == fallback)
        self.assertEqual(calls, [([preferred, fallback], None), (backends, preferred), (backends, fallback)])
        self.assertEqual(checker.summary["front_candidates"], ["racknerd", "US"])
        self.assertEqual(checker._tested(backends, fallback), backends)
        for proxy in backends:
            self.assertEqual(records[dedup_key(proxy)]["front_key"], dedup_key(fallback))

    def test_http_without_front_is_never_probed_directly(self):
        backends = [node("racknerd", 443, "http"), node("美国", 80, "http")]
        checker, records, calls = self.run_check([], backends, lambda proxy, front: True)
        self.assertEqual(calls, [])
        self.assertEqual(checker.summary["front_candidates"], [])
        self.assertEqual(filter_connected(backends, records)[0], [])
        with self.assertRaisesRegex(ValueError, "前置"):
            build_mihomo_config(backends, None, 7890, 9090)
        with self.assertRaisesRegex(ValueError, "前置"):
            build_mihomo_config([backends[1]], "racknerd", 7890, 9090, [backends[0]])

    def test_http_config_pins_verified_front_and_drops_source_dialer(self):
        front = node("verified", 443, "tuic")
        back = dict(node("香港", 80, "http"), **{"dialer-proxy": "old"})
        config = build_mihomo_config([back], front["name"], 7890, 9090, [front])
        self.assertEqual(config["proxies"][0]["dialer-proxy"], "verified")
        self.assertEqual(config["proxy-groups"][0]["proxies"], ["香港"])
        self.assertEqual(back["dialer-proxy"], "old")

    def test_racknerd_protocol_order_and_fallback_stop_at_first_working_chain(self):
        # Display names and latency do not determine protocol priority.
        preferred = [node("tu5-RackNerd", 600, "tuic"),
                     node("racknerd-A", 500, "anytls"),
                     node("hy2-racknerd", 400, "hysteria2"),
                     node("vl-reality-RACKNERD", 300, "vless"),
                     node("vm-argo-racknerd", 200, "vmess")]
        fallback = node("fast ordinary tuic", 1, "tuic")
        back = node("静态 backend", 999)
        for skip_keywords in (["racknerd"], []):
            self.cfg.data["connectivity_skip_keywords"] = skip_keywords
            for index, working in enumerate(preferred + [fallback]):
                with self.subTest(skip=skip_keywords, winner=working["type"]):
                    checker, records, calls = self.run_check(
                        [fallback] + list(reversed(preferred)), [back], lambda p, f: f == working)
                    self.assertEqual([f for _, f in calls], [None] + (preferred + [fallback])[:index + 1])
                    self.assertEqual(checker.summary["front_candidates"],
                                     [p["name"] for p in preferred + [fallback]])
                    self.assertEqual(records[dedup_key(back)]["front_key"], dedup_key(working))

    def test_all_racknerd_candidates_are_exhausted_even_beyond_eight_on_same_server(self):
        preferred = [node(f"tu5-racknerd-{i}", 100 + i, "tuic") for i in range(10)]
        fallback = [node(f"ordinary-{i}", i + 1) for i in range(12)]
        back = node("静态 backend", 999)
        checker, records, calls = self.run_check(preferred + fallback, [back],
                                                lambda p, f: f == fallback[0])
        self.assertEqual([f for _, f in calls], [None] + preferred + [fallback[0]])
        self.assertEqual(len(checker.summary["front_candidates"]), 10 + 8)
        self.assertTrue(records[dedup_key(back)]["connected"])

    def test_each_backend_retries_only_its_own_failed_chain(self):
        tuic, anytls = node("racknerd-tuic", 1, "tuic"), node("racknerd-anytls", 2, "anytls")
        a, b, c = [node(f"静态 {i}", 10 + i) for i in range(3)]
        _, records, calls = self.run_check([tuic, anytls], [a, b, c],
                                          lambda p, f: (p == a and f == tuic) or (p == b and f == anytls))
        self.assertEqual(calls[1:], [([a, b, c], tuic), ([b, c], anytls)])
        self.assertEqual(records[dedup_key(a)]["front_key"], dedup_key(tuic))
        self.assertEqual(records[dedup_key(b)]["front_key"], dedup_key(anytls))
        kept, _ = filter_connected([a, b, c], records)
        self.assertEqual(kept, [a, b])

    def test_failed_racknerd_and_unverified_ordinary_fronts_are_not_candidates(self):
        self.cfg.data["connectivity_skip_keywords"] = ["BWG"]
        rn, skipped, fallback = node("racknerd", 1, "tuic"), node("BWG", 2), node("ordinary", 3)
        back = node("静态 backend", 999)
        checker, _, calls = self.run_check([rn, skipped, fallback], [back], lambda p, f: True,
            {dedup_key(rn): {"connected": False, "measured": False}})
        self.assertEqual([f for _, f in calls], [None, fallback])
        self.assertEqual(checker.summary["front_candidates"], ["ordinary"])

    def test_backend_keyword_exemption_cannot_fake_a_successful_chain(self):
        back, front = node("静态 racknerd", 1), node("racknerd-tuic", 2, "tuic")
        for passed in (False, True):
            with self.subTest(passed=passed):
                checker = MihomoChecker(self.cfg)

                def start(worker, proxies):
                    worker.proc = Mock()
                    worker.proc.poll.return_value = None
                    worker.connection_samples = {back["name"]: {
                        "connectivity_attempts": 3,
                        "connectivity_successes": 2 if passed else 0,
                        "connectivity_required": 2,
                    }}
                    return True

                delays = {back["name"]: 12} if passed else {}
                with (patch.object(MihomoChecker, "start", start),
                      patch.object(MihomoChecker, "stop"),
                      patch.object(MihomoChecker, "connection_batch", return_value=delays) as batch,
                      patch.object(MihomoChecker, "check_one", return_value={"measured": False, "score": None}) as score):
                    rec = checker._check_shard([back], 0, front)[dedup_key(back)]
                batch.assert_called_once_with([back])
                self.assertEqual(rec["connected"], passed)
                self.assertNotIn("connectivity_skipped", rec)
                self.assertEqual(rec["connectivity_attempts"], 3)
                self.assertEqual(rec["front_key"], dedup_key(front))
                if passed:
                    score.assert_called_once_with(back)
                else:
                    score.assert_not_called()

    def test_purity_excluded_front_cannot_displace_a_publishable_chain(self):
        self.cfg.data.update(connectivity_skip_keywords=[], purity_filter_enabled=True, purity_threshold=15)
        tuic, anytls = node("racknerd-tuic", 1, "tuic"), node("racknerd-anytls", 2, "anytls")
        fallback, back = node("ordinary", 3), node("静态 backend", 999)
        for anytls_score, expected in ((5, anytls), (90, fallback)):
            with self.subTest(anytls_score=anytls_score):
                overrides = {dedup_key(p): {"connected": True, "measured": True, "country": "US",
                    "score": score, "delay_ms": 1} for p, score in ((tuic, 90), (anytls, anytls_score), (fallback, 5))}
                _, records, calls = self.run_check([tuic, anytls, fallback], [back], lambda p, f: True, overrides)
                self.assertEqual([f for _, f in calls], [None, expected])
                self.assertEqual(records[dedup_key(back)]["front_key"], dedup_key(expected))


class FrontNameTests(unittest.IsolatedAsyncioTestCase):
    async def test_only_used_fronts_are_marked_with_references_and_scores_preserved(self):
        a = node("5% tu5-racknerd", 1, "tuic")
        b = node("anytls-racknerd", 2, "anytls")
        stale = node(f"90% {FRONT_MARKER} former-front", 3)
        backs = [dict(node(f"静态 {i}", 10 + i), **{"dialer-proxy": p["name"]})
                 for i, p in enumerate([a, a, b])]
        nodes = [a, b, stale] + backs
        doc = {"proxies": nodes, "proxy-groups": [{"name": "all", "proxies": [p["name"] for p in nodes]}]}
        await append_ipv4_names(doc, {})
        self.assertEqual(a["name"], "5% 【本轮前置-2】 tu5-racknerd 8.8.4.4")
        self.assertEqual(b["name"], "【本轮前置-1】 anytls-racknerd 8.8.4.4")
        self.assertNotIn(FRONT_MARKER, stale["name"])
        self.assertEqual(parse_score(a["name"]), 5)
        self.assertEqual([p["dialer-proxy"] for p in backs], [a["name"], a["name"], b["name"]])
        self.assertEqual(doc["proxy-groups"][0]["proxies"], [p["name"] for p in nodes])
        before = copy.deepcopy(doc)
        await append_ipv4_names(doc, {})
        self.assertEqual(doc, before)

    async def test_marker_does_not_break_group_or_exclusion_regexes_on_reapply(self):
        p = node("【本轮前置-300】 tu5-racknerd 8.8.4.4", 1, "tuic")
        self.assertEqual(_matching_nodes([p], [r"^tu5-racknerd$"]), [p["name"]])
        ini = parse_ini("[custom]\nexclude_remarks=^tu5-racknerd$\n")
        self.assertEqual(apply_exclude([p], ini), ([], 1))


class CheckerAddressFamilyTests(unittest.TestCase):
    def test_source_backend_key_is_checked_before_domain_defaults(self):
        back = dict(node("landing", 1080, "socks5"), server="gateway.example.invalid")
        front = node("verified", 443)
        keys = {dedup_key(back)}
        with self.assertRaisesRegex(ValueError, "前置"):
            build_mihomo_config([back], None, 7890, 9090, backend_keys=keys)
        cfg = build_mihomo_config([back], front["name"], 7890, 9090, [front], backend_keys=keys)
        self.assertEqual(cfg["proxies"][0]["dialer-proxy"], front["name"])
        self.assertEqual(cfg["proxies"][0]["ip-version"], "ipv4-prefer")
        self.assertEqual(keys, {dedup_key(back)})

    def test_ipv6_front_with_ipv4_domain_gateway_keeps_original_nodes_unchanged(self):
        front = dict(node("racknerd-tuic", 443, "tuic"), server="2001:db8::1")
        back = dict(node("静态 backend", 8080), server="gateway.example.invalid")
        original = copy.deepcopy([front, back])
        cfg = build_mihomo_config([back], front["name"], 7890, 9090, [front])
        self.assertTrue(cfg["ipv6"])
        self.assertEqual(cfg["proxies"][0]["ip-version"], "ipv4-prefer")
        self.assertEqual(cfg["proxies"][0]["dialer-proxy"], front["name"])
        self.assertNotIn("ip-version", cfg["proxies"][1])
        self.assertEqual([front, back], original)

    def test_explicit_address_family_is_preserved_for_fronts_and_regular_nodes(self):
        for policy in ("dual", "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer"):
            with self.subTest(policy=policy):
                proxy = dict(node("explicit", 443), server="proxy.example.invalid", **{"ip-version": policy})
                cfg = build_mihomo_config([proxy], None, 7890, 9090,
                                         [dict(proxy, name="extra")])
                self.assertEqual([p["ip-version"] for p in cfg["proxies"]], [policy, policy])

    def test_domain_front_gets_ipv4_resolution_without_forcing_ipv6_literal_fronts(self):
        nodes = [dict(node("domain", 443), server="proxy.example.invalid"),
                 dict(node("ipv6", 443), server="2001:db8::1"),
                 dict(node("bracketed", 443), server="[2001:db8::2]"),
                 node("ipv4", 443)]
        cfg = build_mihomo_config([], None, 7890, 9090, nodes)
        self.assertEqual(cfg["proxies"][0]["ip-version"], "ipv4-prefer")
        for p in cfg["proxies"][1:]:
            self.assertNotIn("ip-version", p)


class CurrentFrontGroupTests(unittest.TestCase):
    def test_shared_fronts_once_stale_markers_excluded_and_direct_preserved(self):
        a = node(f"5% {FRONT_MARKER} tu5-racknerd", 1, "tuic")
        b = node(f"15% {FRONT_MARKER} ordinary", 2)
        unused = node(f"{FRONT_MARKER} unused", 3)
        backends = [dict(node(f"静态 {i}", 10 + i), **{"dialer-proxy": p["name"]})
                    for i, p in enumerate([a, b, a])]
        ini = parse_ini("[custom]\ncustom_proxy_group=⏩ 本轮前置分组`select`(本轮前置)`[]DIRECT\n"
                        "custom_proxy_group=🚪 链式前置分组`select`racknerd\n")
        proxies = [a, b, unused] + backends
        doc = {"proxies": proxies, "proxy-groups": build_proxy_groups(proxies, ini)}
        other_before = copy.deepcopy(doc["proxy-groups"][1])
        stats = fill_current_front_groups(doc, ini)
        self.assertEqual(doc["proxy-groups"][0], {"name": "⏩ 本轮前置分组", "type": "select",
                                                 "proxies": [a["name"], b["name"], "DIRECT"]})
        self.assertEqual(stats["current_front_members"], 2)
        self.assertEqual(doc["proxy-groups"][1], other_before)
        self.assertEqual(front_group_from_ini(ini), "🚪 链式前置分组")
        before = copy.deepcopy(doc)
        fill_current_front_groups(doc, ini)
        self.assertEqual(doc, before)

    def test_no_active_front_keeps_explicit_policies_or_reject_placeholder(self):
        for policy, expected in (("`[]DIRECT", ["DIRECT"]), ("`[]REJECT", ["REJECT"]), ("", ["REJECT"])):
            with self.subTest(policy=policy):
                ini = parse_ini("[custom]\ncustom_proxy_group=⏩ 本轮前置分组`select`(本轮前置)" + policy)
                doc = {"proxies": [], "proxy-groups": build_proxy_groups([], ini)}
                self.assertEqual(fill_current_front_groups(doc, ini)["current_front_members"], 0)
                self.assertEqual(doc["proxy-groups"][0]["proxies"], expected)

    def test_group_is_only_created_by_ini_and_udp_backends_do_not_add_fronts(self):
        front = node("racknerd", 1, "tuic")
        udp = dict(node("静态 udp", 2, "tuic"), **{"dialer-proxy": front["name"]})
        ini = parse_ini("[custom]\ncustom_proxy_group=⏩ 本轮前置分组`select`(本轮前置)`[]DIRECT")
        doc = {"proxies": [front, udp], "proxy-groups": build_proxy_groups([front, udp], ini)}
        self.assertEqual(fill_current_front_groups(doc, ini)["current_front_members"], 0)
        self.assertEqual(doc["proxy-groups"][0]["proxies"], ["DIRECT"])
        doc["proxy-groups"] = []
        fill_current_front_groups(doc, parse_ini("[custom]"))
        self.assertEqual(doc["proxy-groups"], [])


class PublishedAddressFamilyTests(unittest.TestCase):
    def test_ipv6_entries_override_disabled_template_without_changing_dns_or_nodes(self):
        proxy = dict(node("IPv6 front", 443, "tuic"), server="2001:db8::1")
        doc = {"proxies": [proxy], "ipv6": False, "dns": {"enable": True, "ipv6": False}}
        original = copy.deepcopy(doc)
        stats = ensure_ipv6_entries(doc)
        self.assertTrue(doc["ipv6"])
        self.assertEqual(doc["dns"], original["dns"])
        self.assertEqual(doc["proxies"], original["proxies"])
        self.assertEqual(stats["ipv6_entry_nodes"], 1)

    def test_ipv4_only_output_keeps_template_setting(self):
        for settings in ({}, {"ipv6": False}, {"ipv6": True}):
            doc = {"proxies": [node("IPv4 front", 443)], **settings}
            before = copy.deepcopy(doc)
            self.assertEqual(ensure_ipv6_entries(doc)["ipv6_entry_nodes"], 0)
            self.assertEqual(doc, before)

    def test_explicit_ipv6_domain_policy_is_usable_in_output(self):
        doc = {"ipv6": False, "proxies": [dict(node("domain", 443), server="example.invalid",
                                                **{"ip-version": "ipv6"})]}
        self.assertEqual(ensure_ipv6_entries(doc)["ipv6_entry_nodes"], 1)
        self.assertTrue(doc["ipv6"])


class PipelineFrontTests(ConfigFixture, unittest.IsolatedAsyncioTestCase):
    def test_racknerd_display_prefers_confirmed_ipv4_and_keeps_unknown_exit(self):
        proxy = dict(node('vl-reality-racknerd-060edc', 443, 'vless'), server='2606:4700::1')
        offline = node('vm-ws-racknerd-060edc', 444, 'vmess')
        worker = MihomoChecker(self.cfg)
        worker.exit_ip_sites = {'8.8.8.8': ['site1', 'site2']}
        record = {}
        with patch('app.purity.sample_exit', return_value=[['2606:4700::1'] * 2] * 2), \
             patch.object(MihomoChecker, '_query_exit', return_value=('8.8.8.8', 'US', None)), \
             patch.object(worker, '_reject_before_scoring', return_value=None):
            worker._precheck_exit(worker, proxy, record)
        self.assertNotIn('exit_ip', record)
        doc = {'proxies': [], 'proxy-groups': [{'name': '自建', 'type': 'select', 'proxies': ['REJECT']}]}
        pipeline.include_racknerd(doc, [proxy, offline], {}, {dedup_key(proxy): record})
        self.assertEqual(doc['proxy-groups'][0]['proxies'], [
            '🇺🇸 美国 RackNerd · VLESS Reality 8.8.8.8', 'RackNerd · VMess WS'])
        self.assertEqual(doc['proxies'][0]['server'], proxy['server'])
        self.assertEqual([dedup_key(item) for item in doc['proxies']], [dedup_key(proxy), dedup_key(offline)])

    def test_standalone_country_belongs_to_displayed_address_and_survives_reapply(self):
        proxy = node("🇯🇵 日本 RackNerd 家宽 1.1.1.1", 443)
        primary = {"fixed_exit": True, "exit_ip": "2606:4700::1", "country": "JP"}
        for record, expected in (
            (dict(primary, score=45), "45% 🇯🇵 日本 RackNerd 家宽 2606:4700::1"),
            (dict(primary, score=45, display_ipv4="8.8.8.8"), "🌐 出口未知 RackNerd 家宽 8.8.8.8"),
            (dict(primary, display_ipv4="8.8.8.8"), "🌐 出口未知 RackNerd 家宽 8.8.8.8"),
            (dict(primary, display_ipv4="8.8.8.8", display_country="US"), "🇺🇸 美国 RackNerd 家宽 8.8.8.8"),
            (dict(primary, display_country="US"), "🇯🇵 日本 RackNerd 家宽 2606:4700::1"),
            (dict(primary, exit_ip="8.8.8.8", display_ipv4="8.8.8.8"), "🇯🇵 日本 RackNerd 家宽 8.8.8.8"),
            ({"country": "US", "exit_unverified": True}, "🌐 出口未知 RackNerd 家宽"),
        ):
            with self.subTest(record=record):
                doc = {"proxies": [], "proxy-groups": []}
                pipeline.include_racknerd(doc, [proxy], {}, {dedup_key(proxy): record})
                self.assertEqual(doc["proxies"][0]["name"], expected)
                reapplied = {"proxies": [], "proxy-groups": []}
                pipeline.include_racknerd(reapplied, doc["proxies"], {})
                self.assertEqual(reapplied, doc)

    async def test_racknerd_bypasses_all_filters_and_reapply(self):
        self.cfg.data.update(included_countries=['JP'], excluded_protocols=['vmess', 'http'],
                             purity_filter_enabled=True, purity_threshold=0)
        first = node('美国 RackNerd', 443, 'vmess')
        nodes = [first, dict(first), node('racknerd-ws', 444, 'vmess'),
                 node('RACKNERD', 445, 'http'), node('美国 other', 446, 'vmess')]
        ini = ('[custom]\nexclude_remarks=(?i)racknerd\n'
               'custom_proxy_group=自建`select`racknerd\nruleset=自建,[]FINAL\n')
        with patch.object(pipeline, 'fetch_subscription', AsyncMock(return_value=nodes)), \
             patch.object(pipeline, 'fetch_text_cached', AsyncMock(return_value=(ini, False))), \
             patch.object(pipeline.converter_mod, 'fetch_base', AsyncMock(return_value={})), \
             patch.object(MihomoChecker, '_run_stage', side_effect=AssertionError('unexpected probe')), \
             patch.object(pipeline, 'run_process', return_value=Mock(returncode=0)):
            state = pipeline.ServiceState()
            for task in (pipeline.run_pipeline, pipeline.reapply_rules):
                report = await task(self.cfg, state)
                self.assertTrue(report['ok'], report)
                self.assertEqual(report['proxies_out'], 4)
                self.assertEqual(report['racknerd_kept'], 4)
                doc = yaml.safe_load(Path(self.cfg.output_path).read_text(encoding='utf-8'))
                self.assertEqual(sorted(proxy['port'] for proxy in doc['proxies']), [443, 443, 444, 445])
                names = {proxy['name'] for proxy in doc['proxies']}
                self.assertEqual(len(names), 4)
                self.assertEqual(set(doc['proxy-groups'][0]['proxies']), names)
                self.assertNotIn('racknerd', str(report.get('rejections')).lower())

    def test_front_group_rejects_indirect_backend_loop(self):
        doc = {"proxies": [node("back", 400, "http")],
               "proxy-groups": [{"name": "前置", "proxies": ["地区"]},
                                {"name": "地区", "proxies": ["back"]}]}
        with self.assertRaisesRegex(pipeline.FetchError, "循环"):
            pipeline.bind_front_group(doc, "前置", [])

    def test_legacy_front_order_and_missing_ini_group(self):
        first, second = node("first", 1), node("second", 2)
        backs = [dict(node(f"back{index}", 10 + index, "http"), **{"dialer-proxy": name})
                 for index, name in enumerate(["first", "second", "second"])]
        doc = {"proxies": [first, second] + backs, "proxy-groups": []}
        fronts = pipeline.published_fronts(doc)
        self.assertEqual(fronts, ["second", "first"])
        pipeline.bind_front_group(doc, "前置", fronts)
        self.assertEqual(doc["proxy-groups"], [{"name": "前置", "type": "select", "proxies": fronts}])
        self.assertTrue(all(p["dialer-proxy"] == "前置" for p in backs))

    async def test_managed_and_imported_backends_survive_merge_and_reapply(self):
        source = {"id": "landing", "url": "https://example.invalid/landing", "backend": True, "min_nodes": 1}
        self.cfg.subscriptions.append(source)
        self.cfg.data.update(backend_keywords=["ISP"], min_nodes_per_subscription=4,
                             fetch_direct_fallback=False, ini_url="https://example.invalid/rules")
        self.cfg.save()
        cfg = Config.load(self.cfg.path)
        front = node("US front", 101, "socks5")
        landing = node("US home", 102, "socks5")
        imported = node("US imported", 103, "socks5")
        keyword = node("US isp", 104, "socks5")
        forged = dict(front, _backend_source=True)
        self.assertFalse(is_backend(forged))
        payloads = {
            cfg.subscriptions[0]["url"]: [forged, landing, dict(imported, **{"dialer-proxy": "untrusted"}), keyword],
            source["url"]: [dict(landing, name="duplicate", _backend_source=True)],
        }
        ini = ("[custom]\ncustom_proxy_group=本轮前置分组`select`.*\n"
               "custom_proxy_group=后置分组`select`[]REJECT\nruleset=DIRECT,[]FINAL\n")
        offline = False

        async def read_body(client, url, **kwargs):
            if offline and url in (source["url"], cfg.ini_url):
                raise pipeline.FetchError("fetch", "offline", kind="transient")
            body = ini if url == cfg.ini_url else yaml.safe_dump({"proxies": payloads[url]})
            return {}, body.encode()

        def stage(checker, nodes, front=None):
            return {dedup_key(p): {"connected": True, "measured": True, "country": "US", "score": 5,
                                   "exit_samples": [[f"8.8.4.{p['port']}"] * 3] * 2,
                                   "front_key": dedup_key(front) if front else None} for p in nodes}

        with patch("app.fetcher.read_body", side_effect=read_body), \
             patch.object(MihomoChecker, "_run_stage", stage), \
             patch.object(pipeline, "run_process", return_value=Mock(returncode=0)):
            first = await pipeline.run_pipeline(cfg, pipeline.ServiceState())
            self.assertTrue(first["ok"], first)
            self.assertEqual(first["dedup_removed"], 1)
            self.assertEqual(len(first["tested_chains"]), 3)
            routes = pipeline.DecisionRecorder(cfg).previous_winner_routes()
            self.assertEqual(routes[config_id(landing)], config_id(front))
            offline = True
            cfg.data["purity_enabled"] = False
            for task in (pipeline.reapply_rules, pipeline.run_pipeline):
                report = await task(cfg, pipeline.ServiceState())
                self.assertTrue(report["ok"], report)
                self.assertTrue(report["ini_cached_fallback"])
                output = Path(cfg.output_path).read_text(encoding="utf-8")
                self.assertNotIn("_backend_source", output)
                self.assertNotIn("untrusted", output)
                doc = yaml.safe_load(output)
                nodes = {p["port"]: p for p in doc["proxies"]}
                self.assertNotIn("dialer-proxy", nodes[101])
                self.assertIn("【本轮前置-3】", nodes[101]["name"])
                for port in (102, 103, 104):
                    self.assertEqual(nodes[port]["dialer-proxy"], nodes[101]["name"])
                self.assertEqual(report["backend_groups_filled"]["后置分组"], 3)
            self.assertEqual(report["sources_cache_fallback"], ["landing"])

    async def test_invalid_ini_cannot_replace_cached_rules(self):
        ini = "[custom]\nruleset=DIRECT,[]FINAL\n"
        offline = pipeline.FetchError("fetch", "offline", kind="transient")
        self.cfg.data.update(ini_url="https://example.invalid/rules", fetch_direct_fallback=False)
        responses = [({}, ini.encode()), ({}, b""), ({}, b"<html>error</html>"), offline]
        async with pipeline.make_client(cfg=self.cfg) as client:
            with patch("app.fetcher.read_body", side_effect=responses):
                await pipeline._fetch_ini(self.cfg, client, {})
                for _ in range(2):
                    with self.assertRaises(pipeline.FetchError):
                        await pipeline._fetch_ini(self.cfg, client, {})
                report = {}
                text, _ = await pipeline._fetch_ini(self.cfg, client, report)
                self.assertEqual(text, ini)
                self.assertTrue(report["ini_cached_fallback"])

    async def test_round_marks_actual_front_and_reapply_preserves_chain(self):
        self.cfg.data.update(purity_filter_enabled=True, purity_threshold=15)
        tuic = dict(node("tu5-racknerd", 100, "tuic"), server="2001:4860::1")
        anytls = dict(node("日本 anytls-racknerd 1.1.1.1", 200, "anytls"), server="2001:4860::1")
        ordinary, back = node("ordinary", 300), node("HTTP backend", 400, "http")
        ps = [tuic, anytls, ordinary, back]
        ini = ("[custom]\ncustom_proxy_group=自建`select`racknerd\n"
               "custom_proxy_group=链式前置`select`[]⏩ 本轮前置分组`[]自建\n"
               "custom_proxy_group=⏩ 本轮前置分组`select`(本轮前置)`[]DIRECT\n"
               "custom_proxy_group=all`select`.*\nruleset=all,[]FINAL\n")
        working = anytls

        def stage(checker, nodes, front=None):
            return {dedup_key(p): {"connected": front is None or dedup_key(front) == dedup_key(working),
                "exit_ip": f"8.8.{p['port'] // 256}.{p['port'] % 256}",
                "exit_samples": [[f"8.8.{p['port'] // 256}.{p['port'] % 256}"] * 3] * 2,
                "connectivity_skipped": front is None and checker.cfg.skips_connectivity(p),
                "measured": True, "country": "US", "score": 90 if checker.cfg.skips_connectivity(p) else 5,
                "delay_ms": 50, "front_key": dedup_key(front) if front else None} for p in nodes}

        async def write(cfg, doc):
            Path(cfg.output_path).parent.mkdir(parents=True, exist_ok=True)
            Path(cfg.output_path).write_text(yaml.safe_dump(doc, allow_unicode=True), encoding="utf-8")

        def read_doc():
            return yaml.safe_load(Path(self.cfg.output_path).read_text(encoding="utf-8"))

        def group_members(doc):
            return next(g["proxies"] for g in doc["proxy-groups"] if "本轮前置" in g["name"])

        with patch.object(pipeline, "fetch_subscription", AsyncMock(side_effect=lambda *a, **kw: copy.deepcopy(ps))), \
             patch.object(pipeline, "fetch_text_cached", AsyncMock(side_effect=lambda *a, **kw: (ini, False))), \
             patch.object(pipeline.converter_mod, "fetch_base", AsyncMock(return_value={"ipv6": False, "dns": {"ipv6": False}})), \
             patch.object(MihomoChecker, "_run_stage", stage), \
             patch.object(pipeline, "_write_output", side_effect=write):
            report = await pipeline.run_pipeline(self.cfg, pipeline.ServiceState())
            self.assertTrue(report["ok"], report)
            self.assertEqual(set(report["check_timings"]), {"direct", "chain"})
            doc = read_doc()
            by_port = {p["port"]: p for p in doc["proxies"]}
            marked = by_port[anytls["port"]]["name"]
            self.assertEqual(marked, "90% 【本轮前置-1】 🇺🇸 美国 anytls-RackNerd 8.8.0.200")
            self.assertNotIn(FRONT_MARKER, by_port[tuic["port"]]["name"])
            self.assertEqual(by_port[back["port"]]["dialer-proxy"], marked)
            self.assertEqual((report["ordinary_nodes_out"], report["backend_total"], report["static_nodes_out"]),
                             (3, 1, 0))
            self.assertEqual([group["name"] for group in doc["proxy-groups"]
                              if by_port[back["port"]]["name"] in group["proxies"]], ["🎯 链式代理后置分组"])
            self.assertEqual(report["tested_chains"], [{"node": by_port[back["port"]]["name"], "front": marked}])
            self.assertIn(marked, next(g for g in doc["proxy-groups"] if g["name"] == "自建")["proxies"])
            self.assertEqual(group_members(doc), [marked, "DIRECT"])
            self.assertEqual(report["current_front_members"], 1)
            self.assertTrue(doc["ipv6"])
            self.assertFalse(doc["dns"]["ipv6"])

            ini = ini.replace("⏩ 本轮前置分组", "🚪 本轮前置分组")
            reapply = await pipeline.reapply_rules(self.cfg, pipeline.ServiceState())
            self.assertTrue(reapply["ok"], reapply)
            self.assertNotIn("check_timings", reapply)
            self.assertIn("load", reapply["step_timings"])
            self.assertNotIn("connectivity", reapply["step_timings"])
            self.assertEqual(read_doc()["proxies"], doc["proxies"])
            self.assertEqual(group_members(read_doc()), [marked, "DIRECT"])
            self.assertEqual(reapply["current_front_groups"], "🚪 本轮前置分组")
            self.assertTrue(read_doc()["ipv6"])

            self.cfg.data.update(purity_enabled=False, purity_filter_enabled=False)
            reapply = await pipeline.reapply_rules(self.cfg, pipeline.ServiceState())
            self.assertTrue(reapply["ok"], reapply)
            refreshed = read_doc()
            self.assertEqual(group_members(refreshed), [marked.removeprefix("90% "), "DIRECT"])
            self.assertEqual(next(p["dialer-proxy"] for p in refreshed["proxies"] if p["type"] == "http"),
                             marked.removeprefix('90% '))
            self.cfg.data.update(purity_enabled=True, purity_filter_enabled=True)

            legacy = copy.deepcopy(doc)
            next(proxy for proxy in legacy["proxies"] if proxy["type"] == "http").pop("dialer-proxy")
            await write(self.cfg, legacy)
            rejected = await pipeline.reapply_rules(self.cfg, pipeline.ServiceState())
            self.assertEqual(rejected["failed_step"], "chain")
            self.assertEqual(read_doc(), legacy)
            self.assertFalse(read_doc()["dns"]["ipv6"])

            # A new round, even from previously generated names, clears stale markers.
            ps = doc["proxies"]
            working = tuic
            report = await pipeline.run_pipeline(self.cfg, pipeline.ServiceState())
            self.assertTrue(report["ok"], report)
            by_port = {p["port"]: p for p in read_doc()["proxies"]}
            self.assertIn("【本轮前置-1】", by_port[tuic["port"]]["name"])
            self.assertNotIn("【本轮前置", by_port[anytls["port"]]["name"])
            self.assertEqual(by_port[back["port"]]["dialer-proxy"], by_port[tuic['port']]['name'])
            self.assertEqual(group_members(read_doc()), [by_port[tuic["port"]]["name"], "DIRECT"])

            # If no complete chain works, no front receives the marker.
            working = node("unavailable", 999)
            report = await pipeline.run_pipeline(self.cfg, pipeline.ServiceState())
            self.assertTrue(report["ok"], report)
            self.assertEqual(report["tested_chains"], [])
            self.assertEqual(report["static_nodes_out"], 0)
            self.assertTrue(all("【本轮前置" not in p["name"] for p in read_doc()["proxies"]))
            self.assertEqual(group_members(read_doc()), ["DIRECT"])
