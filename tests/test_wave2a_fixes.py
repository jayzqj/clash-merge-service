"""Regression tests covering all 9 adjudicated Wave 2A dual-review fixes."""
from __future__ import annotations

import copy
import json
import sqlite3
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import httpx
import yaml

from app import pipeline
from app.attribute_filter import ATTRIBUTE_GROUP_NAME, filter_by_attributes, preview_policy_diff
from app.attribute_store import ExitAttributeStore, clear_exit_cache
from app.config import Config, DEFAULTS
from app.decision_store import DecisionRecorder, get_node_detail, get_run_funnel, init_db, query_nodes, telemetry_path
from app.exit_probe import ExitProbeCoordinator
from app.fixed_exit import ExitHistory, SITES
from app.ippure_parser import parse_ippure_dual
from app.merge import config_id, dedup_key
from app.purity import MihomoChecker
from app.purity_diagnostics import PurityCooldown
from app.purity_history import apply_history, filter_by_purity, load_history
from app.score_cache import ScoreCache, changing_ip_scores

MINIMAL_INI = (
    "[custom]\n"
    "custom_proxy_group=🚀 手动选择`select`[]DIRECT`.*\n"
    "custom_proxy_group=🤖 国外AI`select`[]🚀 手动选择`.*\n"
    "ruleset=🎯 全球直连,[]FINAL\n"
)


class Wave2AFixesTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "output").mkdir(exist_ok=True)
        self.cfg = Config(
            data={
                **copy.deepcopy(DEFAULTS),
                "output_path": str(self.root / "output" / "out.yaml"),
                "mihomo_workdir": str(self.root),
                "notify_enabled": False,
                "included_countries": ["US", "JP"],
                "purity_attr_mode": "dual_track",
            },
            path=self.root / "config.json",
        )

    def test_01_singleflight_leader_ip_mismatch_does_not_taint_follower(self):
        sc = ScoreCache(self.root)
        store = ExitAttributeStore(self.root)
        self.addCleanup(sc.close)
        self.addCleanup(store.close)
        coord = ExitProbeCoordinator(sc, store)

        barrier = threading.Barrier(2)
        calls = 0
        lock = threading.Lock()

        def leader_fetch():
            nonlocal calls
            with lock:
                calls += 1
            time.sleep(0.1)
            dual = parse_ippure_dual({"ip": "9.9.9.9", "fraudScore": 90}, expected_ip="1.1.1.10")
            return {"_dual_result": dual, "attempts": 1}

        def follower_fetch():
            nonlocal calls
            with lock:
                calls += 1
            dual = parse_ippure_dual(
                {"ip": "1.1.1.10", "fraudScore": 6, "isResidential": True, "isBroadcast": False, "countryCode": "US"},
                expected_ip="1.1.1.10",
            )
            return {"_dual_result": dual, "attempts": 2}

        def run_worker(is_leader: bool):
            if not is_leader:
                time.sleep(0.02)
            return coord.probe_dual("1.1.1.10", leader_fetch if is_leader else follower_fetch)

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_lead = pool.submit(run_worker, True)
            f_follow = pool.submit(run_worker, False)
            r_lead = f_lead.result()
            r_follow = f_follow.result()

        self.assertTrue(r_lead.get("purity_ip_mismatch"))
        self.assertFalse(r_follow.get("purity_ip_mismatch"))
        self.assertEqual(r_follow["score"], 6)
        self.assertIs(r_follow["is_residential"], True)
        self.assertEqual(calls, 2)
        # Item 9: multi-attempt HTTP request counting (1 + 2 = 3)
        self.assertEqual(coord.metrics()["ippure_requests_total"], 3)

    def test_02_exit_only_bypasses_purity_history_and_filter(self):
        cfg = Config(
            data={**copy.deepcopy(self.cfg.data), "purity_attr_mode": "exit_only", "purity_filter_enabled": True, "purity_threshold": 5},
            path=self.cfg.path,
        )
        p = {"name": "🇺🇸 US A", "type": "vless", "server": "a.example.com", "port": 443}
        # Seed old history score 80
        (self.root / "purity_history.json").write_text(
            json.dumps({config_id(p): {"score": 80, "exit_hash": "abc"}}), encoding="utf-8"
        )
        res = apply_history(cfg, [p], {dedup_key(p): {"connected": True, "exit_ip": "1.1.1.1"}})
        self.assertIsNone(res[dedup_key(p)]["score"])
        self.assertEqual(res[dedup_key(p)]["score_source"], "none")
        kept, stats = filter_by_purity(cfg, [p], res)
        self.assertEqual(kept, [p])
        self.assertFalse(stats["purity_filter_enabled"])
        self.assertEqual(stats["purity_filter_excluded"], 0)

    def test_03_ipv4_sample_prevents_ipv6_pollution_and_missing_score_keeps_observed_ip(self):
        checker = MihomoChecker(self.cfg)
        checker.score_cache = ScoreCache(self.root)
        checker.attr_store = ExitAttributeStore(self.root)
        checker.probe_coordinator = ExitProbeCoordinator(checker.score_cache, checker.attr_store)
        self.addCleanup(checker.score_cache.close)
        self.addCleanup(checker.attr_store.close)

        p = {"name": "🇺🇸 US V4", "type": "vless", "server": "a.example.com", "port": 443}
        record = {"connected": True, "exit_samples": [["1.1.1.20", "1.1.1.20", None]] * 2}
        # Trace fails; IPPure erroneously returns IPv6
        v6_resp = httpx.Response(200, request=httpx.Request("GET", checker.info_url),
                                 json={"ip": "2606:4700::1", "fraudScore": 3, "isResidential": True, "isBroadcast": False})
        with patch.object(checker, "_exit_trace", return_value=(None, None)), \
             patch.object(checker, "_select"), \
             patch.object(checker, "_info_once", return_value=v6_resp):
            checker._score_connected(checker, p, record)
        self.assertTrue(record.get("purity_ip_mismatch"))
        self.assertIsNone(record.get("score"))
        self.assertIsNone(record.get("is_residential"))

        # Missing fraudScore with valid IPv4 still records exit_ip_sites
        record2 = {"connected": True, "exit_samples": [["8.8.8.20", "8.8.8.20", None]] * 2}
        partial_resp = httpx.Response(200, request=httpx.Request("GET", checker.info_url),
                                      json={"ip": "8.8.8.20", "countryCode": "US", "isResidential": True, "isBroadcast": False})
        with patch.object(checker, "_exit_trace", return_value=("8.8.8.20", "US")), \
             patch.object(checker, "_select"), \
             patch.object(checker, "_info_once", return_value=partial_resp):
            checker._score_connected(checker, p, record2)
        self.assertEqual(record2["exit_ip"], "8.8.8.20")
        self.assertIs(record2["is_residential"], True)
        self.assertIn("8.8.8.20", record2.get("exit_ip_sites", {}))

    def test_05_purity_disabled_blocks_attribute_filter_and_validation(self):
        bad_cfg = Config(
            data={
                **copy.deepcopy(self.cfg.data),
                "purity_attr_mode": "dual_track",
                "purity_enabled": False,
                "attribute_filter_enabled": True,
                "attribute_require_residential": True,
            },
            path=self.cfg.path,
        )
        self.assertTrue(any("IPPure" in e for e in bad_cfg.validate()))
        p = {"name": "🇺🇸 US A", "type": "vless", "server": "a.example.com", "port": 443}
        kept, stats = filter_by_attributes(bad_cfg, [p], {dedup_key(p): {}})
        self.assertEqual(kept, [p])
        self.assertFalse(stats["attribute_filter_active"])

    def test_06_preview_policy_diff_baseline_standby_dedup_exempt_and_groups(self):
        db = telemetry_path(self.cfg.path)
        conn = init_db(db)
        conn.close()
        # Successful full run with a winner, a standby sharing same group, an exempt node, and an actual attribute group
        rec = DecisionRecorder(self.cfg, kind="full", mode="dual_track", run_id="20261221-100000-good01")
        w = {"name": "🇺🇸 W-Dc", "type": "vless", "server": "w.example.com", "port": 443}
        s = {"name": "🇺🇸 S-Res", "type": "vless", "server": "s.example.com", "port": 443}
        ex = {"name": "🇺🇸 RN-Exempt", "type": "vless", "server": "rn.example.com", "port": 443}
        rec.record_probe(ex, {"connected": True, "exit_ip": "8.8.4.4", "connectivity_skipped": True})
        rec.record_winner(w, {"exit_ip": "1.1.1.1", "fixed_exit": True, "score": 5, "attr_status": "valid", "is_residential": False, "is_broadcast": True},
                          assigned_groups=["🎯 纯净优选", ATTRIBUTE_GROUP_NAME],
                          tie_meta={"exit_group_key": "vless|1.1.1.1", "standby_rank": 0})
        rec.record_rejection(s, "exit_dedup", "同出口同协议重复",
                             record={"exit_ip": "1.1.1.1", "fixed_exit": True, "score": 10, "attr_status": "valid", "is_residential": True, "is_broadcast": False},
                             exit_group_key="vless|1.1.1.1", standby_rank=1, winner_config_id=config_id(w))
        rec.record_winner(ex, {"exit_ip": "8.8.4.4", "fixed_exit": True, "score": None, "connectivity_skipped": True},
                          assigned_groups=[], tie_meta={"exit_group_key": "vless|8.8.4.4", "standby_rank": 0})
        rec.flush({"total_in": 3, "proxies_out": 2}, ok=True)

        # Later failed run MUST NOT replace the baseline
        bad = DecisionRecorder(self.cfg, kind="full", mode="dual_track", run_id="20261221-100500-fail01")
        bad.flush({"total_in": 0}, ok=False)

        pv = preview_policy_diff(db, self.cfg, {
            "purity_attr_mode": "dual_track",
            "purity_filter_enabled": True,
            "purity_threshold": 15,
            "attribute_filter_enabled": True,
            "attribute_require_residential": True,
            "attribute_forbid_broadcast": True,
            "attribute_group_enabled": False,
        })
        self.assertEqual(pv["run_id"], "20261221-100000-good01")
        self.assertEqual(pv["current_published_count"], 2)
        # Standby S-Res promoted in place of W-Dc, plus exempt RN-Exempt preserved
        self.assertEqual(pv["projected_published_count"], 2)
        self.assertEqual(pv["added_nodes"], ["🇺🇸 S-Res"])
        self.assertEqual(pv["removed_nodes"], ["🇺🇸 W-Dc"])
        attr_grp = next(g for g in pv["groups"] if g["name"] == ATTRIBUTE_GROUP_NAME)
        self.assertEqual(attr_grp["current_count"], 1)
        self.assertEqual(attr_grp["projected_count"], 0)
        self.assertTrue(attr_grp["emptied"])

    async def test_07_reapply_rules_preserves_attribute_group(self):
        cfg = Config(
            data={**copy.deepcopy(self.cfg.data), "purity_attr_mode": "dual_track", "attribute_group_enabled": True},
            path=self.cfg.path,
        )
        p = {"name": "5% 🇺🇸 美国 住宅 1.1.1.30", "type": "vless", "server": "a.example.com", "port": 443}
        cache = ScoreCache(self.root)
        cache._write("1.1.1.30", "score", {"score": 5})
        cache.close()
        Path(cfg.output_path).write_text(yaml.safe_dump({"proxies": [p], "proxy-groups": []}), encoding="utf-8")
        store = ExitAttributeStore(self.root)
        store.upsert(parse_ippure_dual({"ip": "1.1.1.30", "isResidential": True, "isBroadcast": False, "countryCode": "US"}).attributes)
        store.close()
        with patch("app.pipeline.fetch_text_cached", new=AsyncMock(return_value=(MINIMAL_INI, False))), \
             patch("app.pipeline.run_process", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")):
            report = await pipeline.reapply_rules(cfg, pipeline.ServiceState())
        self.assertTrue(report["ok"], report)
        doc = yaml.safe_load(Path(cfg.output_path).read_text(encoding="utf-8"))
        grp = next(g for g in doc["proxy-groups"] if g["name"] == ATTRIBUTE_GROUP_NAME)
        self.assertEqual(grp["proxies"], [p["name"]])

    def test_08_changing_ip_scores_ignores_legacy_cf_and_clear_exit_cache_atomic(self):
        # Legacy cf_score row must NOT cause 409 when creating a new fraudScore entry.
        sc = ScoreCache(self.root)
        sc._db.execute(
            "INSERT INTO scores (ip, metric, method, score, country, checked_at) VALUES (?, 'cf_score', 'old', 50, NULL, '2026-01-01')",
            ("1.1.1.40",),
        )
        sc._db.commit()
        sc.close()
        with changing_ip_scores(self.root, "1.1.1.40", {"score": 12}, create=True):
            pass

        # History write failure rolls back SQLite deletion
        with patch("app.attribute_store._replace_history", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                clear_exit_cache(self.cfg, "all")
        conn = sqlite3.connect(str(self.root / "ip_scores.sqlite3"))
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM scores WHERE metric='score'").fetchone()[0], 1)
        finally:
            conn.close()

        # scope='all' creates {} even when purity_history.json did not exist
        Path(self.cfg.output_path).write_text(yaml.safe_dump({"proxies": [{"name": "24% 🇺🇸 US", "type": "vless", "server": "a.com", "port": 443}]}), encoding="utf-8")
        hist_path = self.root / "purity_history.json"
        self.assertFalse(hist_path.exists())
        clear_exit_cache(self.cfg, "all")
        self.assertEqual(hist_path.read_text(encoding="utf-8"), "{}")
        self.assertEqual(load_history(self.cfg), {})

    def test_09_snapshot_columns_migration_challenge_backoff_and_early_finish_funnel(self):
        # Create an older schema without attr_checked_at/attr_expires_at/attr_error_reason
        db = telemetry_path(self.cfg.path)
        conn = sqlite3.connect(str(db))
        conn.execute(
            "CREATE TABLE publish_decisions (run_id TEXT, config_id TEXT, probe_id TEXT, display_name TEXT, protocol TEXT, "
            "exit_ip TEXT, ip_family TEXT, exit_status TEXT, country_code TEXT, purity_score INTEGER, purity_source TEXT, "
            "attr_status TEXT, is_residential INTEGER, is_broadcast INTEGER, asn INTEGER, as_organization TEXT, "
            "exit_group_key TEXT, decision_role TEXT, standby_rank INTEGER, winner_config_id TEXT, reject_stage TEXT, "
            "reject_reason TEXT, tie_break_basis TEXT, front_config_id TEXT, assigned_groups TEXT, PRIMARY KEY (run_id, config_id))"
        )
        conn.commit()
        conn.close()

        rec = DecisionRecorder(self.cfg, kind="full", mode="dual_track")
        p = {"name": "🇺🇸 Snap", "type": "vless", "server": "s.example.com", "port": 443}
        rec.record_winner(p, {
            "exit_ip": "1.1.1.50", "fixed_exit": True, "score": 9, "attr_status": "valid",
            "is_residential": True, "is_broadcast": False,
            "attr_checked_at": "2026-12-21T09:00:00+08:00",
            "attr_expires_at": "2026-12-22T09:00:00+08:00",
            "attr_error_reason": None,
        })
        self.assertTrue(rec.flush({"early_finish": True, "protocol_kept": 10, "skipped_nodes": 4, "completed_nodes": 6, "exit_history_kept": 6}, ok=True))

        detail = get_node_detail(db, config_id(p))
        self.assertEqual(detail["attributes"]["checked_at"], "2026-12-21T09:00:00+08:00")
        self.assertEqual(detail["attributes"]["expires_at"], "2026-12-22T09:00:00+08:00")

        funnel = {s["stage"]: s for s in get_run_funnel(db)["stages"]}
        self.assertEqual(funnel["early_finish"]["input"], 10)
        self.assertEqual(funnel["early_finish"]["kept"], 6)
        self.assertEqual(funnel["early_finish"]["rejected"], 4)
        self.assertEqual(funnel["exit_history"]["input"], 6)

        # Challenge 403 without Retry-After applies default 30s cooldown
        checker = MihomoChecker(self.cfg)
        chal = httpx.Response(403, request=httpx.Request("GET", checker.info_url),
                              headers={"cf-mitigated": "challenge"}, text="challenge")
        with patch.object(checker, "_select"), patch.object(checker, "_info_once", return_value=chal):
            coordinator = ExitProbeCoordinator(None, None, cooldown=checker.purity_cooldown)
            result = coordinator.probe_dual("1.1.1.55", lambda: checker.check_one(p, exit_ip="1.1.1.55"))
        self.assertTrue(result.get("rate_limited"))
        rem = checker.purity_cooldown.remaining("1.1.1.55")
        self.assertIsNotNone(rem)
        self.assertTrue(rem["rate_limited"])
        self.assertGreater(rem["seconds"], 0)

        cooldown = checker.purity_cooldown
        cooldown.failed("8.8.8.8", {"source": "评分接口", "status": 503, "retry_after": "30"})
        self.assertFalse(cooldown.remaining("8.8.8.8")["rate_limited"])

    def test_10_final_7_dual_stack_relaxed_isolation(self):
        # P1 #1: relaxed mode with 1 IPv4 site + IPv6 samples prefers IPv4 and strips mismatched IPv6 attributes on verify()
        cfg = Config(
            data={**copy.deepcopy(self.cfg.data), "exit_verification": "relaxed", "exit_policy": "subnet"},
            path=self.cfg.path,
        )
        checker = MihomoChecker(cfg)
        checker.score_cache = ScoreCache(self.root)
        checker.attr_store = ExitAttributeStore(self.root)
        checker.probe_coordinator = ExitProbeCoordinator(checker.score_cache, checker.attr_store)
        self.addCleanup(checker.score_cache.close)
        self.addCleanup(checker.attr_store.close)

        from app.fixed_exit import ExitHistory, SITES
        p = {"name": "🇺🇸 US DualStack", "type": "vless", "server": "ds.example.com", "port": 443}
        rec = {
            "connected": True,
            "exit_samples": [["2606:4700:10::1", "2606:4700:10::1", None]] * 2,
            "exit_ip_sites": {"1.1.1.60": [SITES[0]], "2606:4700:10::1": [SITES[0], SITES[1]]},
        }
        v4_resp = httpx.Response(200, request=httpx.Request("GET", checker.info_url),
                                 json={"ip": "1.1.1.60", "fraudScore": 4, "isResidential": True, "isBroadcast": False, "countryCode": "US"})
        with patch.object(checker, "_exit_trace", return_value=(None, None)), \
             patch.object(checker, "_select"), \
             patch.object(checker, "_info_once", return_value=v4_resp):
            checker._score_connected(checker, p, rec)
        self.assertEqual(rec["exit_ip"], "1.1.1.60")
        self.assertEqual(rec["score"], 4)

        # Hard invariant in ExitHistory.verify(): if final exit_ip differs from probed_ip, strip stale score & attrs
        rec_mismatch = {
            "connected": True,
            "exit_ip": "2606:4700:10::1",
            "exit_samples": [["2606:4700:10::1"] * 3] * 2,
            "exit_ip_sites": {"1.1.1.60": [SITES[0]]},
            "score": 9, "measured": True, "score_source": "current",
            "is_residential": True, "is_broadcast": False, "asn": 13335,
            "as_organization": "CF", "attr_status": "valid",
        }
        h = ExitHistory(cfg)
        h.local_ip = "4.2.2.250"
        h.verify([p], {dedup_key(p): rec_mismatch})
        self.assertEqual(rec_mismatch["exit_ip"], "1.1.1.60")
        for stale in ("score", "measured", "score_source", "is_residential", "is_broadcast", "asn", "as_organization", "attr_status"):
            self.assertNotIn(stale, rec_mismatch)

    def test_11_final_7_ip_mismatch_rotation_allowed_same_subnet_rejected_cross(self):
        from app.fixed_exit import DYNAMIC, ExitHistory
        sc = ScoreCache(self.root)
        store = ExitAttributeStore(self.root)
        self.addCleanup(sc.close)
        self.addCleanup(store.close)
        coord = ExitProbeCoordinator(sc, store)

        # Same /24 mismatch -> purity_mismatch_ip retained, allowed under subnet policy
        res_same = coord.probe_dual(
            "8.8.8.8",
            lambda: {"_dual_result": parse_ippure_dual({"ip": "8.8.8.9", "fraudScore": 50}, expected_ip="8.8.8.8")},
        )
        self.assertTrue(res_same["purity_ip_mismatch"])
        self.assertEqual(res_same["purity_mismatch_ip"], "8.8.8.9")

        p = {"name": "🇺🇸 US Rot", "type": "vless", "server": "r.example.com", "port": 443}
        h = ExitHistory(self.cfg)
        h.local_ip = "4.2.2.250"
        h.policy = "subnet"
        reason, observed = h.evaluate(p, {
            "connected": True,
            "exit_samples": [["8.8.8.8"] * 3] * 2,
            "purity_ip_mismatch": True,
            "purity_mismatch_ip": "8.8.8.9",
        })
        self.assertIsNone(reason)
        self.assertEqual(observed, ["8.8.8.8", "8.8.8.9"])

        # Cross-/24 mismatch -> rejected as DYNAMIC
        reason_x, obs_x = h.evaluate(p, {
            "connected": True,
            "exit_samples": [["8.8.8.8"] * 3] * 2,
            "purity_ip_mismatch": True,
            "purity_mismatch_ip": "1.1.1.1",
        })
        self.assertEqual(reason_x, DYNAMIC)
        self.assertEqual(obs_x, ["1.1.1.1", "8.8.8.8"])

    async def test_12_final_7_reapply_ipv6_exact_exit_and_exit_only_bypass(self):
        # IPv6 exit IP extracted from published node tail, NOT from server IP!
        cfg = Config(
            data={**copy.deepcopy(self.cfg.data), "purity_attr_mode": "dual_track", "attribute_group_enabled": True},
            path=self.cfg.path,
        )
        p_v6 = {"name": "5% 🇺🇸 美国 节点 2606:4700::9", "type": "vless", "server": "1.1.1.99", "port": 443}
        from app.purity_history import apply_history
        from app.merge import dedup_key
        apply_history(cfg, [p_v6], {dedup_key(p_v6): {"exit_ip": "2606:4700::9", "score": 5, "measured": True}})
        Path(cfg.output_path).write_text(yaml.safe_dump({"proxies": [p_v6], "proxy-groups": []}), encoding="utf-8")
        store = ExitAttributeStore(self.root)
        # Entry server IP 1.1.1.99 has FALSE residential; real exit 2606:4700::9 has TRUE residential
        store.upsert(parse_ippure_dual({"ip": "1.1.1.99", "isResidential": False, "isBroadcast": True, "countryCode": "US"}).attributes)
        store.upsert(parse_ippure_dual({"ip": "2606:4700::9", "isResidential": True, "isBroadcast": False, "countryCode": "US"}).attributes)
        store.close()
        with patch("app.pipeline.fetch_text_cached", new=AsyncMock(return_value=(MINIMAL_INI, False))), \
             patch("app.pipeline.run_process", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")):
            report = await pipeline.reapply_rules(cfg, pipeline.ServiceState())
        self.assertTrue(report["ok"], report)
        doc = yaml.safe_load(Path(cfg.output_path).read_text(encoding="utf-8"))
        grp = next(g for g in doc["proxy-groups"] if g["name"] == ATTRIBUTE_GROUP_NAME)
        self.assertEqual(grp["proxies"], [p_v6["name"]])

        # exit_only reapply strips prefix and empties 🎯 纯净优选 (scores={})
        cfg_eo = Config(data={**copy.deepcopy(self.cfg.data), "purity_attr_mode": "exit_only"}, path=self.cfg.path)
        (self.root / "purity_history.json").write_text(
            json.dumps({config_id(p_v6): {"score": 5, "exit_hash": "x"}}), encoding="utf-8"
        )
        with patch("app.pipeline.fetch_text_cached", new=AsyncMock(return_value=(MINIMAL_INI, False))), \
             patch("app.pipeline.run_process", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")):
            rep_eo = await pipeline.reapply_rules(cfg_eo, pipeline.ServiceState())
        self.assertTrue(rep_eo["ok"], rep_eo)
        doc_eo = yaml.safe_load(Path(cfg_eo.output_path).read_text(encoding="utf-8"))
        self.assertFalse(doc_eo["proxies"][0]["name"].startswith("5% "))
        lp = next(g for g in doc_eo["proxy-groups"] if g["name"] == "🎯 纯净优选")
        self.assertEqual(lp["proxies"], ["REJECT"])

    def test_13_final_7_preview_dedup_on_relaxed_null_group_key(self):
        db = telemetry_path(self.cfg.path)
        rec = DecisionRecorder(self.cfg, kind="full", mode="dual_track", run_id="20261221-120000-prev01")
        w = {"name": "🇺🇸 W", "type": "vless", "server": "w.example.com", "port": 443}
        p_rej = {"name": "🇺🇸 RejSameExit", "type": "vless", "server": "r.example.com", "port": 443}
        rec.record_winner(w, {"exit_ip": "1.1.1.1", "fixed_exit": True, "score": 10},
                          assigned_groups=["🎯 纯净优选"], tie_meta={"exit_group_key": "vless|1.1.1.1", "standby_rank": 0})
        # Rejected before best_per_exit -> exit_group_key is None!
        rec.record_rejection(p_rej, "purity_filter", "纯净度过滤",
                             record={"exit_ip": "1.1.1.1", "fixed_exit": True, "score": 25}, exit_group_key=None)
        rec.flush({"total_in": 2, "proxies_out": 1}, ok=True)

        pv = preview_policy_diff(db, self.cfg, {"purity_filter_enabled": False})
        self.assertEqual(pv["projected_published_count"], 1)
        self.assertEqual(pv["added_nodes"], [])

    def test_14_final_7_chain_precheck_funnel_balance_and_history_oserror_rollback(self):
        # Funnel balance with chain_precheck + exit_dedup + chain_filter
        db = telemetry_path(self.cfg.path)
        rec = DecisionRecorder(self.cfg, kind="full", mode="dual_track", run_id="20261221-120500-funn01")
        rec.flush({
            "renamed_keyword_kept": 10,
            "chain_precheck_excluded": 2,
            "chain_precheck_kept": 8,
            "exit_dedup_removed": 1,
            "exit_dedup_kept": 7,
            "chain_final_excluded": 1,
            "chain_dependency_kept": 6,
            "chain_dependency_excluded": 3,
        }, ok=True)
        stages = {s["stage"]: s for s in get_run_funnel(db, run_id="20261221-120500-funn01")["stages"]}
        self.assertEqual(stages["chain_precheck"], {"stage": "chain_precheck", "label": "前置预检", "input": 10, "kept": 8, "rejected": 2})
        self.assertEqual(stages["exit_dedup"], {"stage": "exit_dedup", "label": "同出口同协议择优", "input": 8, "kept": 7, "rejected": 1})
        self.assertEqual(stages["chain_filter"], {"stage": "chain_filter", "label": "链式依赖终检", "input": 7, "kept": 6, "rejected": 1})

        # OSError while reading purity_history.json MUST NOT swallow and commit SQLite deletion
        sc = ScoreCache(self.root)
        sc._write("1.1.1.88", "score", {"score": 10, "country": "US"})
        sc.close()
        hist_path = self.root / "purity_history.json"
        hist_path.write_text("{}", encoding="utf-8")
        with patch.object(Path, "read_text", side_effect=PermissionError("no read")):
            with self.assertRaises(PermissionError):
                clear_exit_cache(self.cfg, "ip", "1.1.1.88")
        conn = sqlite3.connect(str(self.root / "ip_scores.sqlite3"))
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM scores WHERE ip='1.1.1.88'").fetchone()[0], 1)
        finally:
            conn.close()

    async def test_15_dual_stack_country_isolation_and_real_pipeline_chain_funnel(self):
        # 1) Dual-stack: IPv6 trace returns 'US', relaxed_v4 picks '1.1.1.25',
        # IPPure response for 1.1.1.25 omits countryCode -> must NOT inherit IPv6 'US'!
        cfg_rel = Config(
            data={**copy.deepcopy(DEFAULTS), "purity_attr_mode": "dual_track", "exit_verification": "relaxed", "notify_enabled": False},
            path=self.root / "config_rel_cc.json",
        )
        checker = MihomoChecker(cfg_rel)
        checker.exit_history = ExitHistory(cfg_rel)
        checker.exit_history.local_ip = "4.2.2.250"
        checker.score_cache = ScoreCache(self.root)
        attr_store = ExitAttributeStore(self.root)
        self.addCleanup(checker.score_cache.close)
        self.addCleanup(attr_store.close)
        checker.probe_coordinator = ExitProbeCoordinator(checker.score_cache, attr_store)

        node = {"name": "DualNoCountry", "type": "vless", "server": "ds2.example.com", "port": 443}
        record = {
            "connected": True,
            "exit_samples": [["2606:4700:10::99", "2606:4700:10::99"], ["2606:4700:10::99", "2606:4700:10::99"]],
            "exit_ip_sites": {"1.1.1.25": [SITES[0]]},
        }
        with patch("app.purity.local_ipv4", return_value="4.2.2.250"), \
             patch.object(MihomoChecker, "_exit_trace", return_value=("2606:4700:10::99", "US")), \
             patch.object(MihomoChecker, "_select"), \
             patch.object(MihomoChecker, "_info_once") as info_mock:
            resp = MagicMock()
            resp.status_code = 200
            resp.headers = {}
            resp.text = "{}"
            resp.json.return_value = {"ip": "1.1.1.25", "fraudScore": 12, "isResidential": True, "isBroadcast": False}
            info_mock.return_value = resp
            checker._score_connected(checker, node, record)

        self.assertEqual(record["exit_ip"], "1.1.1.25")
        self.assertIsNone(record.get("country"))

        # Also check exit_only (not enabled) with dual-stack relaxed: IPv6 trace must not overwrite IPv4 exit_ip or country
        cfg_eo = Config(
            data={**copy.deepcopy(DEFAULTS), "purity_attr_mode": "exit_only", "exit_verification": "relaxed", "notify_enabled": False},
            path=self.root / "config_eo_cc.json",
        )
        checker_eo = MihomoChecker(cfg_eo)
        checker_eo.exit_history = ExitHistory(cfg_eo)
        checker_eo.exit_history.local_ip = "4.2.2.250"
        rec_eo = {
            "connected": True,
            "exit_samples": [["2606:4700:10::98", "2606:4700:10::98"]],
            "exit_ip_sites": {"1.1.1.27": [SITES[0]]},
        }
        with patch("app.purity.local_ipv4", return_value="4.2.2.250"), \
             patch.object(MihomoChecker, "_exit_trace", return_value=("2606:4700:10::98", "US")):
            checker_eo._score_connected(checker_eo, node, rec_eo)
        self.assertEqual(rec_eo["exit_ip"], "1.1.1.27")
        self.assertIsNone(rec_eo.get("country"))

        # Also verify ExitHistory.verify() strips stale country whenever probed_ip != final exit_ip
        rec_stale = {
            "connected": True,
            "exit_ip": "2606:4700:10::77",
            "trace_ip": "1.1.1.26",
            "country": "US",
            "score": 8,
            "exit_samples": [["2606:4700:10::77", "2606:4700:10::77"], ["2606:4700:10::77", "2606:4700:10::77"]],
            "exit_ip_sites": {"1.1.1.26": [SITES[0]]},
        }
        checker.exit_history.verify([node], {dedup_key(node): rec_stale})
        self.assertEqual(rec_stale["exit_ip"], "1.1.1.26")
        self.assertIsNone(rec_stale.get("country"))
        self.assertIsNone(rec_stale.get("score"))

        # 2) Real run_pipeline() end-to-end funnel & drill-down with:
        #    - 1 active RackNerd front added at chain-filter (+1 into chain_precheck_input)
        #    - 1 backend tied to the active RackNerd front (survives!)
        #    - 1 backend tied to a missing front (rejected at chain_precheck!)
        #    - 2 ordinary fronts sharing an exit IP (1 wins, 1 standby in exit_dedup)
        #    - 1 backend tied to the losing ordinary front (survives precheck, rejected at chain_filter!)
        rn_front = {"name": "🇺🇸 RackNerd LA", "type": "vless", "server": "rn.example.com", "port": 443, "uuid": "u-rn"}
        ord_winner = {"name": "🇺🇸 普通前置Fast", "type": "vless", "server": "ow.example.com", "port": 443, "uuid": "u-ow"}
        ord_loser = {"name": "🇺🇸 普通前置Slow", "type": "vless", "server": "ol.example.com", "port": 443, "uuid": "u-ol"}
        back_good = {"name": "US-静态01🇺🇸「洛杉矶」 8.8.4.11", "type": "socks5", "server": "8.8.4.11", "port": 1080}
        back_pre_fail = {"name": "US-静态02🇺🇸「纽约」 8.8.4.12", "type": "socks5", "server": "8.8.4.12", "port": 1080}
        back_fin_fail = {"name": "US-静态03🇺🇸「达拉斯」 8.8.4.13", "type": "socks5", "server": "8.8.4.13", "port": 1080}
        missing_front_key = "vless|ghost.example.com|443|ghost"

        sub_nodes = [rn_front, ord_winner, ord_loser, back_good, back_pre_fail, back_fin_fail]

        class RealChainFakeChecker:
            def __init__(self, cfg):
                self.cfg = cfg
                self.summary = {}
                self.exit_history = None
                self.purity_cooldown = None
                self.progress = None
                self.finish_requested = None
                self.custom_front_key = None

            def cancel(self):
                pass

            def check_all(self, proxies):
                out = {}
                ip_map = {
                    dedup_key(rn_front): ("8.8.4.1", 20, None),
                    dedup_key(ord_winner): ("8.8.4.2", 15, None),
                    dedup_key(ord_loser): ("8.8.4.2", 120, None),  # same exit IP as ord_winner, slower -> standby!
                    dedup_key(back_good): ("8.8.4.11", 30, dedup_key(rn_front)),
                    dedup_key(back_pre_fail): ("8.8.4.12", 35, missing_front_key),
                    dedup_key(back_fin_fail): ("8.8.4.13", 40, dedup_key(ord_loser)),
                }
                for p in proxies:
                    k = dedup_key(p)
                    ip, delay, fkey = ip_map[k]
                    rec = {
                        "connected": True,
                        "exit_ip": ip,
                        "exit_samples": [[ip, ip, ip], [ip, ip, ip]],
                        "exit_site_stats": {SITES[0]: {"有效": 2}, SITES[1]: {"有效": 2}},
                        "exit_ip_sites": {ip: [SITES[0], SITES[1]]},
                        "connectivity_attempts": 3,
                        "connectivity_successes": 3,
                        "connectivity_samples_ms": [delay] * 3,
                        "delay_ms": delay,
                        "country": "US",
                        "measured": True,
                        "score": 10,
                        "score_source": "current",
                        "match": True,
                    }
                    if fkey:
                        rec["front_key"] = fkey
                    out[k] = rec
                if self.exit_history is not None:
                    self.exit_history.verify(list(proxies), out)
                return out

        run_dir = self.root / "real_chain_funnel"
        run_dir.mkdir()
        (run_dir / "output").mkdir()
        cfg_pipe = Config(
            data={
                **copy.deepcopy(self.cfg.data),
                "subscriptions": [{"id": "s1", "name": "S1", "url": "https://example.com/sub.yaml", "enabled": True}],
                "output_path": str(run_dir / "output" / "out.yaml"),
                "mihomo_workdir": str(run_dir),
                "purity_attr_mode": "dual_track",
            },
            path=run_dir / "config.json",
        )
        state = pipeline.ServiceState()
        fake_validate = SimpleNamespace(returncode=0, stdout="", stderr="")
        with patch("app.pipeline.fetch_subscription", new=AsyncMock(return_value=copy.deepcopy(sub_nodes))), \
             patch("app.pipeline.fetch_text_cached", new=AsyncMock(return_value=(MINIMAL_INI, False))), \
             patch("app.pipeline.MihomoChecker", new=RealChainFakeChecker), \
             patch("app.pipeline.run_process", return_value=fake_validate):
            rep = await pipeline.run_pipeline(cfg_pipe, state, manual=True)

        self.assertTrue(rep["ok"], rep)
        db_pipe = telemetry_path(cfg_pipe.path)
        funnel = get_run_funnel(db_pipe, run_id="latest")
        stages = {s["stage"]: s for s in funnel["stages"]}
        # 5 non-RackNerd nodes pass renamed_filter; +1 active RackNerd front -> chain_precheck input = 6!
        # 1 precheck fail (back_pre_fail) -> kept = 5
        # 1 exit_dedup standby (ord_loser) -> kept = 4
        # 1 final chain fail (back_fin_fail whose front ord_loser lost exit_dedup) -> kept = 3!
        self.assertEqual(stages["renamed_filter"]["kept"], 5)
        self.assertEqual(stages["chain_precheck"], {"stage": "chain_precheck", "label": "前置预检", "input": 6, "kept": 5, "rejected": 1})
        self.assertEqual(stages["exit_dedup"], {"stage": "exit_dedup", "label": "同出口同协议择优", "input": 5, "kept": 4, "rejected": 1})
        self.assertEqual(stages["chain_filter"], {"stage": "chain_filter", "label": "链式依赖终检", "input": 4, "kept": 3, "rejected": 1})

        pre_nodes = query_nodes(db_pipe, run_id="latest", role="rejected", reject_stage="chain_precheck")
        fin_nodes = query_nodes(db_pipe, run_id="latest", role="rejected", reject_stage="chain_filter")
        self.assertEqual([n["config_id"] for n in pre_nodes["items"]], [config_id(back_pre_fail)])
        self.assertEqual([n["config_id"] for n in fin_nodes["items"]], [config_id(back_fin_fail)])


if __name__ == "__main__":
    unittest.main()
