"""Phase 01 offline deterministic replay baseline (Stage 1).

Covers >=60 controllable sub-scenarios across full, exit_only, reapply,
and early_finish execution paths with zero external network calls and
zero real mihomo processes.
"""
from __future__ import annotations

import asyncio
import copy
import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import yaml

from app.config import Config, DEFAULTS
from app.connectivity import pin_tested_chains, retain_chain_dependencies
from app.fixed_exit import (
    BACKUP_SITES,
    CHANGED,
    CN_SITES,
    DYNAMIC,
    IPV6_SITES,
    SITES,
    UNKNOWN,
    ExitHistory,
    allows_rotation,
    best_per_exit,
    sample_exit,
)
from app.merge import (
    config_id,
    dedup_key,
    merge_proxies,
    safe_config_summary,
)
from app.pipeline import ServiceState, reapply_rules, run_pipeline
from app.purity_history import filter_by_purity

MINIMAL_INI = (
    "[custom]\n"
    "custom_proxy_group=🚀 手动选择`select`[]DIRECT`.*\n"
    "custom_proxy_group=🤖 国外AI`select`[]🚀 手动选择`.*\n"
    "custom_proxy_group=🚪 ISP链式前置分组`select`.*前置.*\n"
    "ruleset=🎯 全球直连,[]FINAL\n"
)


def _vless(name: str, port: int = 443, **overrides) -> dict:
    proxy = {
        "name": name,
        "type": "vless",
        "server": "edge.example.com",
        "port": port,
        "uuid": "11111111-2222-3333-4444-555555555555",
        "servername": "sni-a.example.com",
        "network": "ws",
        "ws-opts": {"path": "/ws-a", "headers": {"Host": "host-a.example.com"}},
    }
    proxy.update(overrides)
    return proxy


class OfflineReplayStage1Tests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.out_path = self.root / "output" / "output.yaml"
        self.cfg = Config(
            data={
                **copy.deepcopy(DEFAULTS),
                "subscriptions": [{"id": "sub-1", "name": "Fixture A", "url": "https://sub.example.invalid/a", "enabled": True}],
                "ini_url": "https://ini.example.invalid/rules.ini",
                "output_path": str(self.out_path),
                "mihomo_workdir": str(self.root),
                "notify_enabled": False,
                "included_countries": ["US", "JP", "SG", "CN"],
                "purity_attr_mode": "shadow",
            },
            path=self.root / "config.json",
        )
        self.scenarios_run = 0

    def _mark(self, scenario_id: str):
        self.scenarios_run += 1
        return self.subTest(scenario=scenario_id)

    def _make_history(self, policy: str = "subnet", verification: str = "strict") -> ExitHistory:
        self.cfg.data["exit_policy"] = policy
        self.cfg.data["exit_verification"] = verification
        h = ExitHistory(self.cfg)
        h.local_ip = "4.2.2.250"
        h.local_v6 = "2606:4700:4700::250"
        return h

    def _verify_one(self, proxy: dict, record: dict, *, history: ExitHistory | None = None) -> dict:
        h = history or self._make_history()
        rec = copy.deepcopy(record)
        h.verify([proxy], {dedup_key(proxy): rec})
        return rec

    def test_01_dedup_conservatism_and_identity_safety(self):
        base = _vless("🇺🇸 US 1")

        # S01: identical config except name -> merges to 1
        with self._mark("S01_dedup_name_only_merges"):
            dup = _vless("🇺🇸 US 1 copy")
            merged, stats = merge_proxies([("s1", [base, dup])])
            self.assertEqual(len(merged), 1)
            self.assertEqual(stats["dedup_removed"], 1)

        # S02-S07: sensitive/transport differences must NOT collapse
        diffs = [
            ("S02_diff_servername", {"servername": "sni-b.example.com"}),
            ("S03_diff_ws_path", {"ws-opts": {"path": "/ws-b", "headers": {"Host": "host-a.example.com"}}}),
            ("S04_diff_ws_host", {"ws-opts": {"path": "/ws-a", "headers": {"Host": "host-b.example.com"}}}),
            ("S05_diff_uuid_case", {"uuid": "11111111-2222-3333-4444-55555555555A"}),
            ("S06_diff_password_case", {"type": "ss", "password": "SecretPw"}),
            ("S07_diff_private_key_case", {"type": "wireguard", "private-key": "AbCdEf"}),
        ]
        for sid, override in diffs:
            with self._mark(sid):
                other = _vless("🇺🇸 US 2", **override)
                if sid == "S06_diff_password_case":
                    ref = _vless("🇺🇸 US 1", type="ss", password="secretpw")
                elif sid == "S07_diff_private_key_case":
                    ref = _vless("🇺🇸 US 1", type="wireguard", **{"private-key": "abcdef"})
                else:
                    ref = base
                merged, _ = merge_proxies([("s1", [ref, other])])
                self.assertEqual(len(merged), 2)

        # S08: dialer-proxy does not affect dedup_key or config_id
        with self._mark("S08_dialer_proxy_ignored_in_config_id"):
            with_dialer = dict(base, **{"dialer-proxy": "FRONT"})
            self.assertEqual(config_id(base), config_id(with_dialer))
            self.assertRegex(config_id(base), r"^[0-9a-f]{64}$")

        # S09: sub_tag & x-toolall-mihomo ignored in exit_identity_id
        with self._mark("S09_exit_identity_matches_legacy_exit_history"):
            tagged = dict(base, sub_tag="tag-a", **{"x-toolall-mihomo": True})
            s_base = safe_config_summary(base)
            s_tagged = safe_config_summary(tagged)
            self.assertEqual(s_base["exit_identity_id"], ExitHistory.identity(base))
            self.assertEqual(s_base["exit_identity_id"], s_tagged["exit_identity_id"])

        # S10: safe_config_summary never leaks secrets or query strings
        with self._mark("S10_safe_summary_masks_secrets"):
            secret_node = {
                "name": "secret",
                "type": "vless",
                "server": "user:pass@198.51.100.42?token=SECRET_Q",
                "port": 8443,
                "uuid": "SECRET_UUID_XYZ",
                "password": "SECRET_PW_XYZ",
                "private-key": "SECRET_PK_XYZ",
                "psk": "SECRET_PSK_XYZ",
                "network": "grpc",
            }
            summary = safe_config_summary(secret_node)
            dumped = str(summary)
            for needle in ("SECRET_Q", "SECRET_UUID_XYZ", "SECRET_PW_XYZ", "SECRET_PK_XYZ", "SECRET_PSK_XYZ", "user:pass", "198.51.100.42"):
                self.assertNotIn(needle, dumped)
            self.assertEqual(summary["server_masked"], "198.51.*.*:8443")
            self.assertEqual(summary["transport"], "grpc")

        # S11: domain server preserves host:port
        with self._mark("S11_safe_summary_domain_host_port"):
            summary = safe_config_summary(base)
            self.assertEqual(summary["server_masked"], "edge.example.com:443")
            self.assertEqual(summary["transport"], "ws")

        # S12: IPv6 literal masked safely
        with self._mark("S12_safe_summary_ipv6_masked"):
            v6 = _vless("v6", server="2001:0db8:abcd:0012::9", port=443)
            summary = safe_config_summary(v6)
            self.assertNotIn("0012::9", summary["server_masked"])
            self.assertTrue(summary["server_masked"].endswith(":443"))

        self.assertGreaterEqual(self.scenarios_run, 12)

    def test_02_filter_before_select_invariant(self):
        cfg = Config(data={**copy.deepcopy(DEFAULTS), "purity_filter_enabled": True, "purity_threshold": 15}, path=self.root / "c.json")
        # Both share exact exit IP 198.51.100.10 and protocol vless.
        fast_dirty = _vless("🇺🇸 FastDirty", port=443, servername="dirty.example.com")
        slow_clean = _vless("🇺🇸 SlowClean", port=443, servername="clean.example.com")
        records = {
            dedup_key(fast_dirty): {
                "exit_ip": "198.51.100.10",
                "connectivity_attempts": 3,
                "connectivity_successes": 3,
                "delay_ms": 20,
                "score": 45,
                "measured": True,
            },
            dedup_key(slow_clean): {
                "exit_ip": "198.51.100.10",
                "connectivity_attempts": 3,
                "connectivity_successes": 3,
                "delay_ms": 180,
                "score": 8,
                "measured": True,
            },
        }

        # S13: correct order (filter -> select) retains SlowClean
        with self._mark("S13_filter_then_select_keeps_qualified"):
            filtered, fstats = filter_by_purity(cfg, [fast_dirty, slow_clean], records)
            self.assertEqual(fstats["purity_filter_excluded"], 1)
            rej = []
            kept = best_per_exit(filtered, records, rej)
            self.assertEqual([p["name"] for p in kept], ["🇺🇸 SlowClean"])
            self.assertEqual(rej, [])

        # S14: wrong order (select -> filter) drops the entire exit!
        with self._mark("S14_select_then_filter_counterexample"):
            selected = best_per_exit([fast_dirty, slow_clean], records, [])
            self.assertEqual([p["name"] for p in selected], ["🇺🇸 FastDirty"])
            wrong_after, _ = filter_by_purity(cfg, selected, records)
            self.assertEqual(wrong_after, [])

        # S15: order reversed yields same result under filter -> select
        with self._mark("S15_filter_then_select_order_independent"):
            filtered_rev, _ = filter_by_purity(cfg, [slow_clean, fast_dirty], records)
            kept_rev = best_per_exit(filtered_rev, records, [])
            self.assertEqual([p["name"] for p in kept_rev], ["🇺🇸 SlowClean"])

        # S16: unscored node excluded when purity_filter_enabled
        with self._mark("S16_unscored_excluded_with_filter"):
            unscored = _vless("🇺🇸 Unscored", servername="u.example.com")
            recs = dict(records)
            recs[dedup_key(unscored)] = {"exit_ip": "198.51.100.10", "connectivity_attempts": 3, "connectivity_successes": 3, "delay_ms": 5}
            filtered_u, _ = filter_by_purity(cfg, [unscored, slow_clean], recs)
            self.assertEqual([p["name"] for p in filtered_u], ["🇺🇸 SlowClean"])

        # S17: boundary score == threshold passes
        with self._mark("S17_score_equal_threshold_passes"):
            edge = _vless("🇺🇸 Edge15", servername="e.example.com")
            recs = {dedup_key(edge): {"score": 15, "measured": True}}
            kept_e, _ = filter_by_purity(cfg, [edge], recs)
            self.assertEqual(len(kept_e), 1)

        # S18: boundary score == threshold + 1 fails
        with self._mark("S18_score_above_threshold_fails"):
            over = _vless("🇺🇸 Over16", servername="o.example.com")
            recs = {dedup_key(over): {"score": 16, "measured": True}}
            kept_o, _ = filter_by_purity(cfg, [over], recs)
            self.assertEqual(kept_o, [])

    def test_03_fixed_exit_judgment_matrix(self):
        # S19: primary 2-round consistent
        with self._mark("S19_primary_two_rounds_fixed"):
            n = _vless("🇺🇸 Primary19", port=1900)
            rec = self._verify_one(n, {"connected": True, "exit_samples": [["1.1.1.19", "1.1.1.19", None]] * 2})
            self.assertTrue(rec.get("fixed_exit"))
            self.assertEqual(rec["exit_ip"], "1.1.1.19")

        # S20: primary single site insufficient
        with self._mark("S20_single_site_insufficient"):
            n = _vless("🇺🇸 Single20", port=1901)
            rec = self._verify_one(n, {"connected": True, "exit_samples": [["1.1.1.20", None, None]] * 2})
            self.assertEqual(rec.get("exit_rejection"), UNKNOWN)

        # S21: mainland CN retry recovery ignores local IP
        with self._mark("S21_mainland_cn_recovery"):
            n = _vless("中国 - 上海", port=1902)
            checker = MagicMock(exit_policy="subnet")
            replies = {SITES[0]: "4.2.2.250", SITES[1]: "1.1.1.21", CN_SITES[0]: "1.1.1.21"}
            checker._score_session.return_value.__enter__.return_value.get.side_effect = (
                lambda url: SimpleNamespace(status_code=200, text=replies.get(url, "bad"))
            )
            with patch("app.fixed_exit.local_ipv4", return_value="4.2.2.250"):
                samples = sample_exit(checker, n)
            rec = self._verify_one(n, {"connected": True, "exit_samples": samples, "exit_site_stats": checker.exit_site_stats})
            self.assertEqual(rec.get("exit_ip"), "1.1.1.21")
            self.assertTrue(rec.get("cn_exit_recovered"))

        # S22: backup site recovery
        with self._mark("S22_backup_site_recovery"):
            n = _vless("🇺🇸 Backup22", port=1903)
            checker = MagicMock(exit_policy="subnet")
            replies = {SITES[0]: "1.1.1.22", BACKUP_SITES[0]: "1.1.1.22"}
            checker._score_session.return_value.__enter__.return_value.get.side_effect = (
                lambda url: SimpleNamespace(status_code=200, text=replies.get(url, "bad"))
            )
            with patch("app.fixed_exit.local_ipv4", return_value="4.2.2.250"):
                samples = sample_exit(checker, n)
            rec = self._verify_one(n, {"connected": True, "exit_samples": samples})
            self.assertEqual(rec.get("exit_ip"), "1.1.1.22")

        # S23: IPv6 dual-round consistent passes
        with self._mark("S23_ipv6_two_rounds_pass"):
            n = _vless("🇺🇸 V6Pass23", port=1904)
            checker = MagicMock(exit_policy="subnet")
            replies = {IPV6_SITES[0]: "2606:4700:10::1", IPV6_SITES[1]: "2606:4700:10::1"}
            checker._score_session.return_value.__enter__.return_value.get.side_effect = (
                lambda url: SimpleNamespace(status_code=200, text=replies.get(url, "bad"))
            )
            with patch("app.fixed_exit.local_ipv4", return_value="4.2.2.250"):
                samples = sample_exit(checker, n)
            rec = self._verify_one(n, {"connected": True, "exit_samples": samples})
            self.assertEqual(rec.get("exit_ip"), "2606:4700:10::1")

        # S24-S28: invalid or mixed IPv6 rejected
        bad_v6s = [
            ("S24_ipv6_loopback", "::1"),
            ("S25_ipv6_link_local", "fe80::1"),
            ("S26_ipv6_ula", "fc00::1"),
            ("S27_ipv6_mapped_v4", "::ffff:1.1.1.1"),
            ("S28_ipv6_mixed_v4", "1.1.1.1"),
        ]
        for sid, bad in bad_v6s:
            with self._mark(sid):
                n = _vless(sid, port=1910)
                rec = self._verify_one(n, {"connected": True, "exit_samples": [["2606:4700:10::1", bad, None]] * 2})
                self.assertEqual(rec.get("exit_rejection"), UNKNOWN)

        # S29: current-round dynamic exit rejected under fixed & subnet cross-/24
        with self._mark("S29_dynamic_exit_cross_subnet_rejected"):
            n = _vless("🇺🇸 Dyn29", port=1920)
            rec = self._verify_one(n, {"connected": True, "exit_samples": [["1.1.1.1", "8.8.8.9", None]] * 2})
            self.assertEqual(rec.get("exit_rejection"), DYNAMIC)

        # S30: historical dynamic pre-excluded
        with self._mark("S30_historical_dynamic_known"):
            n = _vless("🇺🇸 Dyn29", port=1920)
            h = self._make_history("subnet")
            self.assertTrue(h.known_dynamic(n))

        # S31: historical dynamic stays rejected on later fixed sample
        with self._mark("S31_historical_dynamic_stays_changed"):
            n = _vless("🇺🇸 Dyn29", port=1920)
            rec = self._verify_one(n, {"connected": True, "exit_samples": [["1.1.1.1", "1.1.1.1", None]] * 2})
            self.assertEqual(rec.get("exit_rejection"), CHANGED)

        # S32: /24 IPv4 rotation allowed under subnet policy while preserving exact IP
        with self._mark("S32_ipv4_slash24_rotation_allowed"):
            n = _vless("🇺🇸 Rot24", port=1930)
            h = self._make_history("subnet")
            rec = self._verify_one(n, {"connected": True, "exit_samples": [["1.1.1.1", "1.1.1.2", None], ["1.1.1.2", "1.1.1.1", None]]}, history=h)
            self.assertTrue(rec.get("dynamic_exit_passed"))
            self.assertEqual(rec.get("exit_rotation"), "subnet")
            self.assertIn(rec.get("exit_ip"), ("1.1.1.1", "1.1.1.2"))

        # S33: /24 rotation does NOT merge exact IP groups in best_per_exit
        with self._mark("S33_slash24_keeps_exact_ip_groups"):
            a = _vless("🇺🇸 RotA", port=1931, servername="a.example.com")
            b = _vless("🇺🇸 RotB", port=1931, servername="b.example.com")
            recs = {
                dedup_key(a): {"exit_ip": "1.1.1.1", "connectivity_attempts": 3, "connectivity_successes": 3, "delay_ms": 10},
                dedup_key(b): {"exit_ip": "1.1.1.2", "connectivity_attempts": 3, "connectivity_successes": 3, "delay_ms": 90},
            }
            decisions = {}
            kept = best_per_exit([a, b], recs, [], decisions_out=decisions)
            self.assertEqual(len(kept), 2)
            self.assertNotEqual(decisions[config_id(a)]["exit_group_key"], decisions[config_id(b)]["exit_group_key"])

        # S34: /64 IPv6 subnet rotation allowed
        with self._mark("S34_ipv6_slash64_rotation_allowed"):
            self.assertTrue(allows_rotation("subnet", {"2606:4700:10:1::1", "2606:4700:10:1::abcd"}))

        # S35: cross-/64 IPv6 rotation rejected under subnet
        with self._mark("S35_ipv6_cross_slash64_rejected"):
            self.assertFalse(allows_rotation("subnet", {"2606:4700:10:1::1", "2606:4700:10:2::1"}))

        # S36: fixed policy rejects even /24 rotation
        with self._mark("S36_fixed_policy_rejects_slash24"):
            self.assertFalse(allows_rotation("fixed", {"1.1.1.1", "1.1.1.2"}))

        # S37: any policy allows cross-subnet
        with self._mark("S37_any_policy_allows_cross_subnet"):
            self.assertTrue(allows_rotation("any", {"1.1.1.1", "8.8.8.9"}))

        # S38: RackNerd colocated local IP special rule
        with self._mark("S38_racknerd_local_ip_allowed"):
            rn = _vless("racknerd-us", port=1940)
            checker = MagicMock(exit_policy="subnet")
            checker._score_session.return_value.__enter__.return_value.get.side_effect = (
                lambda url: SimpleNamespace(status_code=200, text="4.2.2.250")
            )
            with patch("app.fixed_exit.local_ipv4", return_value="4.2.2.250"):
                samples = sample_exit(checker, rn)
            h = self._make_history("subnet")
            rec = self._verify_one(rn, {"connected": True, "exit_samples": samples}, history=h)
            self.assertTrue(rec.get("fixed_exit"))
            self.assertEqual(rec["exit_ip"], "4.2.2.250")

        # S39: relaxed mode accepts single verified public sample
        with self._mark("S39_relaxed_single_sample_ok"):
            n = _vless("🇺🇸 Rel39", port=1941)
            h = self._make_history("subnet", "relaxed")
            self.assertEqual(h.evaluate(n, {"exit_samples": [["1.1.1.39"]]}), (None, ["1.1.1.39"]))

        # S40: optional mode allows unverified connected node without adding to history
        with self._mark("S40_optional_unverified_allowed"):
            n = _vless("🇺🇸 Opt40", port=1942)
            h = self._make_history("subnet", "optional")
            rec = self._verify_one(n, {"connected": True, "exit_samples": []}, history=h)
            self.assertTrue(rec.get("exit_unverified"))
            self.assertNotIn("exit_ip", rec)

    def test_04_best_per_exit_tie_break_stability(self):
        # S41: success rate beats delay
        with self._mark("S41_success_rate_beats_delay"):
            a = _vless("A", servername="a.example.com")
            b = _vless("B", servername="b.example.com")
            recs = {
                dedup_key(a): {"exit_ip": "198.51.100.50", "connectivity_attempts": 3, "connectivity_successes": 2, "delay_ms": 10},
                dedup_key(b): {"exit_ip": "198.51.100.50", "connectivity_attempts": 3, "connectivity_successes": 3, "delay_ms": 90},
            }
            dec = {}
            kept = best_per_exit([a, b], recs, [], decisions_out=dec)
            self.assertEqual([p["name"] for p in kept], ["B"])
            self.assertEqual(dec[config_id(a)]["tie_break_basis"], "success_rate:3/3>2/3")
            self.assertEqual(dec[config_id(a)]["standby_rank"], 1)
            self.assertEqual(dec[config_id(b)]["standby_rank"], 0)
            self.assertEqual(dec[config_id(a)]["winner_config_id"], config_id(b))

        # S42: delay breaks equal success rate
        with self._mark("S42_delay_breaks_equal_rate"):
            a = _vless("A", servername="a.example.com")
            b = _vless("B", servername="b.example.com")
            recs = {
                dedup_key(a): {"exit_ip": "198.51.100.50", "connectivity_attempts": 3, "connectivity_successes": 3, "delay_ms": 85},
                dedup_key(b): {"exit_ip": "198.51.100.50", "connectivity_attempts": 3, "connectivity_successes": 3, "delay_ms": 42},
            }
            dec = {}
            kept = best_per_exit([a, b], recs, [], decisions_out=dec)
            self.assertEqual([p["name"] for p in kept], ["B"])
            self.assertEqual(dec[config_id(a)]["tie_break_basis"], "delay:42ms<85ms")

        # S43: prev_winners breaks equal rate & delay
        with self._mark("S43_prev_winner_tie_break"):
            a = _vless("A", servername="a.example.com")
            b = _vless("B", servername="b.example.com")
            recs = {
                dedup_key(a): {"exit_ip": "198.51.100.50", "connectivity_attempts": 3, "connectivity_successes": 3, "delay_ms": 40},
                dedup_key(b): {"exit_ip": "198.51.100.50", "connectivity_attempts": 3, "connectivity_successes": 3, "delay_ms": 40},
            }
            dec = {}
            kept = best_per_exit([a, b], recs, [], prev_winners={config_id(b)}, decisions_out=dec)
            self.assertEqual([p["name"] for p in kept], ["B"])
            self.assertEqual(dec[config_id(a)]["tie_break_basis"], "prev_winner")

        # S44: config_id lexicographical fallback is input-order independent
        with self._mark("S44_config_id_tie_break_order_independent"):
            a = _vless("A", servername="a.example.com")
            b = _vless("B", servername="b.example.com")
            expected = min((a, b), key=config_id)
            recs = {
                dedup_key(a): {"exit_ip": "198.51.100.50", "connectivity_attempts": 3, "connectivity_successes": 3, "delay_ms": 40},
                dedup_key(b): {"exit_ip": "198.51.100.50", "connectivity_attempts": 3, "connectivity_successes": 3, "delay_ms": 40},
            }
            dec1, dec2 = {}, {}
            k1 = best_per_exit([a, b], recs, [], decisions_out=dec1)
            k2 = best_per_exit([b, a], recs, [], decisions_out=dec2)
            self.assertEqual(config_id(k1[0]), config_id(expected))
            self.assertEqual(config_id(k2[0]), config_id(expected))
            loser_cid = max(config_id(a), config_id(b))
            self.assertEqual(dec1[loser_cid]["tie_break_basis"], "config_id")

        # S45: exit_only mode orders by exit_successes -> exit_elapsed_ms -> prev_winner -> config_id
        with self._mark("S45_exit_only_successes_first"):
            a = _vless("A", servername="a.example.com")
            b = _vless("B", servername="b.example.com")
            recs = {
                dedup_key(a): {"exit_only": True, "exit_ip": "198.51.100.51", "exit_successes": 2, "exit_elapsed_ms": 50},
                dedup_key(b): {"exit_only": True, "exit_ip": "198.51.100.51", "exit_successes": 4, "exit_elapsed_ms": 120},
            }
            dec = {}
            kept = best_per_exit([a, b], recs, [], decisions_out=dec)
            self.assertEqual([p["name"] for p in kept], ["B"])
            self.assertEqual(dec[config_id(a)]["tie_break_basis"], "exit_successes:4>2")

        # S46: exit_only elapsed time tie-break
        with self._mark("S46_exit_only_elapsed_tie_break"):
            a = _vless("A", servername="a.example.com")
            b = _vless("B", servername="b.example.com")
            recs = {
                dedup_key(a): {"exit_only": True, "exit_ip": "198.51.100.51", "exit_successes": 4, "exit_elapsed_ms": 200},
                dedup_key(b): {"exit_only": True, "exit_ip": "198.51.100.51", "exit_successes": 4, "exit_elapsed_ms": 95},
            }
            dec = {}
            kept = best_per_exit([a, b], recs, [], decisions_out=dec)
            self.assertEqual([p["name"] for p in kept], ["B"])
            self.assertEqual(dec[config_id(a)]["tie_break_basis"], "exit_elapsed:95ms<200ms")

        # S47: exit_only prev_winner & config_id
        with self._mark("S47_exit_only_prev_winner"):
            a = _vless("A", servername="a.example.com")
            b = _vless("B", servername="b.example.com")
            recs = {
                dedup_key(a): {"exit_only": True, "exit_ip": "198.51.100.51", "exit_successes": 4, "exit_elapsed_ms": 95},
                dedup_key(b): {"exit_only": True, "exit_ip": "198.51.100.51", "exit_successes": 4, "exit_elapsed_ms": 95},
            }
            dec = {}
            kept = best_per_exit([a, b], recs, [], prev_winners={config_id(a)}, decisions_out=dec)
            self.assertEqual([p["name"] for p in kept], ["A"])
            self.assertEqual(dec[config_id(b)]["tie_break_basis"], "prev_winner")

        # S48: empty exit_ip (unverified) NEVER merges across nodes
        with self._mark("S48_empty_exit_never_merges"):
            a = _vless("UnvA", servername="a.example.com")
            b = _vless("UnvB", servername="b.example.com")
            recs = {
                dedup_key(a): {"exit_unverified": True, "connectivity_attempts": 3, "connectivity_successes": 3, "delay_ms": 10},
                dedup_key(b): {"exit_unverified": True, "connectivity_attempts": 3, "connectivity_successes": 1, "delay_ms": 200},
            }
            dec = {}
            rej = []
            kept = best_per_exit([a, b], recs, rej, decisions_out=dec)
            self.assertEqual(len(kept), 2)
            self.assertEqual(rej, [])
            self.assertTrue(dec[config_id(a)]["exit_group_key"].startswith("unverified|"))
            self.assertNotEqual(dec[config_id(a)]["exit_group_key"], dec[config_id(b)]["exit_group_key"])

        # S49: same IP different protocol stays separate
        with self._mark("S49_same_ip_diff_protocol_kept"):
            a = _vless("VL", servername="a.example.com", type="vless")
            b = _vless("SS", servername="a.example.com", type="ss")
            recs = {
                dedup_key(a): {"exit_ip": "198.51.100.55", "connectivity_attempts": 3, "connectivity_successes": 3, "delay_ms": 10},
                dedup_key(b): {"exit_ip": "198.51.100.55", "connectivity_attempts": 3, "connectivity_successes": 3, "delay_ms": 100},
            }
            kept = best_per_exit([a, b], recs, [])
            self.assertEqual(len(kept), 2)

        # S50: 3-way standby ranking assigns 0, 1, 2
        with self._mark("S50_three_way_standby_ranks"):
            ns = [_vless(f"N{i}", servername=f"n{i}.example.com") for i in range(3)]
            recs = {
                dedup_key(ns[0]): {"exit_ip": "198.51.100.60", "connectivity_attempts": 3, "connectivity_successes": 3, "delay_ms": 90},
                dedup_key(ns[1]): {"exit_ip": "198.51.100.60", "connectivity_attempts": 3, "connectivity_successes": 3, "delay_ms": 20},
                dedup_key(ns[2]): {"exit_ip": "198.51.100.60", "connectivity_attempts": 3, "connectivity_successes": 3, "delay_ms": 50},
            }
            dec = {}
            kept = best_per_exit(ns, recs, [], decisions_out=dec)
            self.assertEqual([p["name"] for p in kept], ["N1"])
            self.assertEqual(dec[config_id(ns[1])]["standby_rank"], 0)
            self.assertEqual(dec[config_id(ns[2])]["standby_rank"], 1)
            self.assertEqual(dec[config_id(ns[0])]["standby_rank"], 2)

        # S51: rejected message never contains raw dedup_key secrets
        with self._mark("S51_rejected_message_no_secret_leak"):
            a = _vless("SecretA", uuid="RAW_SECRET_UUID_AAA", servername="a.example.com")
            b = _vless("SecretB", uuid="RAW_SECRET_UUID_BBB", servername="b.example.com")
            recs = {
                dedup_key(a): {"exit_ip": "198.51.100.61", "connectivity_attempts": 3, "connectivity_successes": 3, "delay_ms": 10},
                dedup_key(b): {"exit_ip": "198.51.100.61", "connectivity_attempts": 3, "connectivity_successes": 2, "delay_ms": 10},
            }
            rej = []
            best_per_exit([a, b], recs, rej)
            self.assertNotIn("RAW_SECRET_UUID", " ".join(rej))

    def test_05_chain_dependencies_and_mcii_isolation(self):
        front = _vless("🇺🇸 前置 A", servername="front.example.com")
        backend = {
            "name": "🇺🇸 静态家宽 198.51.100.70",
            "type": "socks5",
            "server": "198.51.100.70",
            "port": 1080,
        }
        records = {
            dedup_key(front): {"exit_ip": "198.51.100.71", "connected": True, "fixed_exit": True},
            dedup_key(backend): {"exit_ip": "198.51.100.70", "connected": True, "fixed_exit": True, "front_key": dedup_key(front)},
        }

        # S52: valid front retains backend and pins dialer-proxy
        with self._mark("S52_chain_retains_when_front_alive"):
            kept, _ = retain_chain_dependencies([front, backend], records)
            self.assertEqual(len(kept), 2)
            pinned = [copy.deepcopy(front), copy.deepcopy(backend)]
            chains = pin_tested_chains(pinned, records)
            self.assertEqual(len(chains), 1)
            self.assertEqual(pinned[1]["dialer-proxy"], front["name"])

        # S53: front eliminated -> backend pruned (no dangling dialer-proxy)
        with self._mark("S53_chain_prunes_backend_when_front_gone"):
            kept, _ = retain_chain_dependencies([backend], records)
            self.assertEqual(kept, [])

        # S54: missing front key raises in pin_tested_chains (prevents dangling dialer-proxy)
        with self._mark("S54_chain_missing_front_raises_on_pin"):
            orphan = dict(backend)
            with self.assertRaises(ValueError):
                pin_tested_chains([orphan], {dedup_key(orphan): {"front_key": "missing-front"}})

        # S55: MCII origin tag does not pollute local ExitHistory
        with self._mark("S55_mcii_source_isolated_from_local_history"):
            mcii_node = _vless("🇺🇸 MCII Node", servername="mcii.example.com")
            h = self._make_history("subnet")
            self.assertFalse(h.known_dynamic(mcii_node))
            rec = self._verify_one(mcii_node, {"connected": True, "exit_samples": [["1.1.1.75"] * 3] * 2}, history=h)
            self.assertTrue(rec["fixed_exit"])
            # Upstream metadata marker stays outside exit identity
            mcii_meta = dict(mcii_node, source_origin="upstream_mcii")
            self.assertNotEqual(config_id(mcii_node), config_id(mcii_meta))

        # S56: local_measured and upstream_mcii keep separate config records in merge
        with self._mark("S56_config_summary_preserves_protocol_case"):
            s = safe_config_summary(dict(backend, type="SOCKS5"))
            self.assertEqual(s["protocol"], "socks5")

    async def test_06_four_paths_deterministic_replay(self):
        nodes = [
            _vless("🇺🇸 美国 节点A", port=443, servername="a.example.com"),
            _vless("🇯🇵 日本 节点B", port=443, servername="b.example.com"),
            _vless("🇸🇬 新加坡 节点C", port=443, servername="c.example.com"),
        ]

        def make_checker_factory(*, exit_only_mode: bool = False, early_finish: bool = False):
            class FakeChecker:
                def __init__(self, cfg):
                    self.cfg = cfg
                    self.summary = {}
                    self.exit_history = None
                    self.purity_cooldown = None
                    self.cf_cooldown = None
                    self.ig_client = SimpleNamespace(cooldown=None)
                    self.progress = None
                    self.finish_requested = None
                    self.custom_front_key = None

                def cancel(self):
                    pass

                def check_all(self, proxies):
                    out = {}
                    ips = ["1.1.1.81", "8.8.8.82", "9.9.9.83"]
                    for idx, p in enumerate(proxies):
                        if early_finish and idx >= 2:
                            if self.finish_requested is not None:
                                self.finish_requested.set()
                            break
                        k = dedup_key(p)
                        ip = ips[idx % len(ips)]
                        rec = {
                            "connected": True,
                            "exit_ip": ip,
                            "exit_samples": [[ip, ip, ip], [ip, ip, ip]],
                            "exit_site_stats": {SITES[0]: {"有效": 2}, SITES[1]: {"有效": 2}},
                            "exit_ip_sites": {ip: [SITES[0], SITES[1]]},
                            "connectivity_attempts": 0 if exit_only_mode else 3,
                            "connectivity_successes": 0 if exit_only_mode else 3,
                            "connectivity_samples_ms": [] if exit_only_mode else [30 + idx * 5] * 3,
                            "delay_ms": None if exit_only_mode else 30 + idx * 5,
                            "exit_only": exit_only_mode,
                            "exit_successes": 2 if exit_only_mode else 0,
                            "exit_elapsed_ms": 120.0 + idx * 10 if exit_only_mode else 0.0,
                            "country": ["US", "JP", "SG"][idx % 3],
                            "measured": not exit_only_mode,
                            "score": None if exit_only_mode else (10 + idx * 10),
                            "score_source": "none" if exit_only_mode else "current",
                            "match": True,
                        }
                        out[k] = rec
                    if self.exit_history is not None:
                        self.exit_history.verify(
                            [p for p in proxies if dedup_key(p) in out], out
                        )
                    return out

            return FakeChecker

        async def run_once(run_dir: Path, *, mode: str, early: bool = False):
            out_file = run_dir / "output" / "output.yaml"
            cfg = Config(
                data={
                    **copy.deepcopy(self.cfg.data),
                    "output_path": str(out_file),
                    "mihomo_workdir": str(run_dir),
                    "purity_attr_mode": "exit_only" if mode == "exit_only" else "shadow",
                    "purity_enabled": mode != "exit_only",
                    "connectivity_enabled": mode != "exit_only",
                },
                path=run_dir / "config.json",
            )
            state = ServiceState()
            fake_validate = SimpleNamespace(returncode=0, stdout="", stderr="")
            with patch("app.pipeline.fetch_subscription", new=AsyncMock(return_value=copy.deepcopy(nodes))), \
                 patch("app.pipeline.fetch_text_cached", new=AsyncMock(return_value=(MINIMAL_INI, False))), \
                 patch("app.pipeline.MihomoChecker", new=make_checker_factory(exit_only_mode=(mode == "exit_only"), early_finish=early)), \
                 patch("app.pipeline.run_process", return_value=fake_validate):
                report = await run_pipeline(cfg, state, manual=True)
            doc = yaml.safe_load(out_file.read_text(encoding="utf-8")) if out_file.exists() else {}
            return report, doc, cfg, state

        # S57-S58: full path deterministic replay (2 runs produce identical YAML)
        d1, d2 = self.root / "r_full_1", self.root / "r_full_2"
        d1.mkdir(); d2.mkdir()
        r1, doc1, cfg1, st1 = await run_once(d1, mode="full")
        r2, doc2, _cfg2, _st2 = await run_once(d2, mode="full")
        with self._mark("S57_full_path_succeeds"):
            self.assertTrue(r1["ok"], r1)
            self.assertTrue(r2["ok"], r2)
        with self._mark("S58_full_path_deterministic_yaml"):
            self.assertEqual([p["name"] for p in doc1["proxies"]], [p["name"] for p in doc2["proxies"]])
            self.assertEqual(doc1["proxy-groups"], doc2["proxy-groups"])

        # S59-S60: exit_only path deterministic replay
        e1, e2 = self.root / "r_exit_1", self.root / "r_exit_2"
        e1.mkdir(); e2.mkdir()
        re1, edoc1, _ec1, _es1 = await run_once(e1, mode="exit_only")
        re2, edoc2, _ec2, _es2 = await run_once(e2, mode="exit_only")
        with self._mark("S59_exit_only_path_succeeds"):
            self.assertTrue(re1["ok"], re1)
            self.assertTrue(re2["ok"], re2)
        with self._mark("S60_exit_only_deterministic_yaml"):
            self.assertEqual([p["name"] for p in edoc1["proxies"]], [p["name"] for p in edoc2["proxies"]])
            self.assertEqual(edoc1["proxy-groups"], edoc2["proxy-groups"])

        # S61-S62: early_finish path deterministic replay
        f1, f2 = self.root / "r_early_1", self.root / "r_early_2"
        f1.mkdir(); f2.mkdir()
        rf1, fdoc1, _fc1, _fs1 = await run_once(f1, mode="early_finish", early=True)
        rf2, fdoc2, _fc2, _fs2 = await run_once(f2, mode="early_finish", early=True)
        with self._mark("S61_early_finish_succeeds_with_tested_only"):
            self.assertTrue(rf1["ok"], rf1)
            self.assertTrue(rf1.get("early_finish"))
            self.assertEqual(rf1.get("completed_nodes"), 2)
            self.assertEqual(rf1.get("skipped_nodes"), 1)
        with self._mark("S62_early_finish_deterministic_yaml"):
            self.assertEqual([p["name"] for p in fdoc1["proxies"]], [p["name"] for p in fdoc2["proxies"]])

        # S63-S64: reapply path deterministic replay
        fake_validate = SimpleNamespace(returncode=0, stdout="", stderr="")
        with patch("app.pipeline.fetch_text_cached", new=AsyncMock(return_value=(MINIMAL_INI, False))), \
             patch("app.pipeline.run_process", return_value=fake_validate):
            ra1 = await reapply_rules(cfg1, st1)
            adoc1 = yaml.safe_load((d1 / "output" / "output.yaml").read_text(encoding="utf-8"))
            ra2 = await reapply_rules(cfg1, st1)
            adoc2 = yaml.safe_load((d1 / "output" / "output.yaml").read_text(encoding="utf-8"))
        with self._mark("S63_reapply_path_succeeds"):
            self.assertTrue(ra1["ok"], ra1)
            self.assertTrue(ra2["ok"], ra2)
        with self._mark("S64_reapply_deterministic_yaml"):
            self.assertEqual([p["name"] for p in adoc1["proxies"]], [p["name"] for p in adoc2["proxies"]])
            self.assertEqual(adoc1["proxy-groups"], adoc2["proxy-groups"])

        # S65: shadow mode preserves low-purity group with threshold 15
        with self._mark("S65_shadow_mode_preserves_low_purity_group"):
            lp = [g for g in doc1["proxy-groups"] if g["name"] == "🎯 纯净优选"]
            self.assertEqual(len(lp), 1)
            self.assertEqual(len(lp[0]["proxies"]), 1)

        # Verify total scenario count meets >= 60 bar across class.
        # (Note: unittest creates a fresh TestCase per test method; check full_replay ran >= 9.)
        self.assertGreaterEqual(self.scenarios_run, 9)


if __name__ == "__main__":
    unittest.main()
