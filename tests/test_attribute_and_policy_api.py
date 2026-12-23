"""Wave 2 tests: attribute_filter, attribute group, /api/exit-attributes*, /api/policy/preview, and legacy config compatibility."""
from __future__ import annotations

import copy
import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import web
from app.attribute_filter import ATTRIBUTE_GROUP_NAME, add_attribute_group, filter_by_attributes, preview_policy_diff
from app.attribute_store import ExitAttributeStore
from app.config import Config, DEFAULTS
from app.decision_store import DecisionRecorder, init_db, telemetry_path
from app.ippure_parser import parse_ippure_dual
from app.exit_probe import ExitProbeCoordinator
from app.fixed_exit import best_per_exit
from app.merge import config_id, dedup_key
from app.purity_history import filter_by_purity
from app.pipeline import ServiceState
from app.score_cache import ScoreCache


class AttributeAndPolicyApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cfg = Config(
            data={
                **copy.deepcopy(DEFAULTS),
                "output_path": str(self.root / "output" / "output.yaml"),
                "notify_enabled": False,
                "purity_attr_mode": "dual_track",
                "attribute_filter_enabled": True,
                "attribute_require_residential": True,
                "attribute_forbid_broadcast": True,
                "attribute_group_enabled": True,
            },
            path=self.root / "config.json",
        )
        self.state = ServiceState()

    def test_deprecated_config_keys_ignored_smoothly_on_load(self):
        cfg_file = self.root / "legacy.json"
        import json
        cfg_file.write_text(json.dumps({
            "linuxdo_purity_threshold": 9,
            "cloudflare_enabled": False,
            "cloudflare_ig_enabled": False,
            "purity_threshold": 15,
            "notify_enabled": False,
        }), encoding="utf-8")
        loaded = Config.load(cfg_file)
        self.assertNotIn("linuxdo_purity_threshold", loaded.data)
        self.assertNotIn("cloudflare_enabled", loaded.data)
        self.assertNotIn("cloudflare_ig_enabled", loaded.data)
        self.assertEqual(loaded.data["purity_threshold"], 15)
        self.assertEqual(loaded.validate(), [])

    def test_attribute_filter_respects_mode_and_builds_optional_group(self):
        p_res = {"name": "🇺🇸 ResClean", "type": "vless", "server": "a.example.com", "port": 443}
        p_dc = {"name": "🇯🇵 DcNode", "type": "vless", "server": "b.example.com", "port": 443}
        p_null = {"name": "🇸🇬 NullNode", "type": "vless", "server": "c.example.com", "port": 443}
        p_http = {"name": "🇺🇸 HttpRes", "type": "http", "server": "d.example.com", "port": 80}
        records = {
            dedup_key(p_res): {"is_residential": True, "is_broadcast": False, "score": 8},
            dedup_key(p_dc): {"is_residential": False, "is_broadcast": True, "score": 8},
            dedup_key(p_null): {"is_residential": None, "is_broadcast": None, "score": 8},
            dedup_key(p_http): {"is_residential": True, "is_broadcast": False, "score": 8},
        }
        # shadow mode MUST NOT exclude
        shadow_cfg = Config(data={**copy.deepcopy(self.cfg.data), "purity_attr_mode": "shadow"}, path=self.cfg.path)
        kept_s, stats_s = filter_by_attributes(shadow_cfg, [p_res, p_dc, p_null], records)
        self.assertEqual(len(kept_s), 3)
        self.assertFalse(stats_s["attribute_filter_active"])

        # dual_track mode filters strictly (NULL excluded when require_residential=True)
        kept_d, stats_d = filter_by_attributes(self.cfg, [p_res, p_dc, p_null], records)
        self.assertEqual([p["name"] for p in kept_d], ["🇺🇸 ResClean"])
        self.assertEqual(stats_d["attribute_filter_excluded"], 2)

        # Optional group excludes http proxies and mounts to parents
        doc = {
            "proxies": [p_res, p_dc, p_null, p_http],
            "proxy-groups": [
                {"name": "🚀 手动选择", "type": "select", "proxies": ["DIRECT"]},
                {"name": "🤖 国外AI", "type": "select", "proxies": ["DIRECT"]},
            ],
        }
        rec_by_name = {p["name"]: records[dedup_key(p)] for p in [p_res, p_dc, p_null, p_http]}
        gstats = add_attribute_group(doc, doc["proxies"], rec_by_name, self.cfg)
        self.assertEqual(gstats["attribute_group"], ATTRIBUTE_GROUP_NAME)
        self.assertEqual(gstats["attribute_group_members"], 1)
        group = next(g for g in doc["proxy-groups"] if g["name"] == ATTRIBUTE_GROUP_NAME)
        self.assertEqual(group["proxies"], ["🇺🇸 ResClean"])
        self.assertIn(ATTRIBUTE_GROUP_NAME, doc["proxy-groups"][0]["proxies"])
        self.assertIn(ATTRIBUTE_GROUP_NAME, doc["proxy-groups"][1]["proxies"])

    def test_exit_attributes_and_policy_preview_endpoints(self):
        # Seed score_cache + exit_attributes + telemetry run
        sc = ScoreCache(self.root)
        sc._write("1.1.1.10", "score", {"score": 5, "country": "US"})
        sc._write("8.8.8.20", "score", {"score": 30, "country": "JP"})
        sc.close()

        store = ExitAttributeStore(self.root)
        store.upsert(parse_ippure_dual({"ip": "1.1.1.10", "isResidential": True, "isBroadcast": False, "asn": 13335, "asOrganization": "ResISP", "countryCode": "US"}).attributes)
        store.upsert(parse_ippure_dual({"ip": "8.8.8.20", "isResidential": False, "isBroadcast": True, "asn": 15169, "asOrganization": "DcISP", "countryCode": "JP"}).attributes)
        store.upsert(parse_ippure_dual({"ip": "2606:4700::5", "countryCode": "SG", "asn": 13335}).attributes)
        store.close()

        rec = DecisionRecorder(self.cfg, kind="full", mode="dual_track")
        p1 = {"name": "🇺🇸 CleanRes", "type": "vless", "server": "a.example.com", "port": 443}
        p2 = {"name": "🇯🇵 HighDc", "type": "vless", "server": "b.example.com", "port": 443}
        rec.record_winner(p1, {"exit_ip": "1.1.1.10", "fixed_exit": True, "country": "US", "score": 5, "attr_status": "valid", "is_residential": True, "is_broadcast": False}, assigned_groups=["🎯 纯净优选"])
        rec.record_winner(p2, {"exit_ip": "8.8.8.20", "fixed_exit": True, "country": "JP", "score": 30, "attr_status": "valid", "is_residential": False, "is_broadcast": True}, assigned_groups=[])
        rec.flush({"total_in": 2, "proxies_out": 2}, ok=True)

        client = TestClient(web.app)
        self.addCleanup(client.close)
        client.auth = (web.ADMIN_USER, "pw")
        client.headers["X-Requested-With"] = "XMLHttpRequest"

        with patch.object(web, "CFG", self.cfg), patch.object(web, "STATE", self.state), patch.object(web, "_admin_password", "pw"):
            # GET /api/exit-attributes filters
            all_rows = client.get("/api/exit-attributes").json()
            self.assertEqual(all_rows["total"], 3)
            unknown_res = client.get("/api/exit-attributes?is_residential=unknown").json()
            self.assertEqual([i["ip"] for i in unknown_res["items"]], ["2606:4700::5"])
            only_res = client.get("/api/exit-attributes?is_residential=true").json()
            self.assertEqual([i["ip"] for i in only_res["items"]], ["1.1.1.10"])

            # POST /api/policy/preview
            pv = client.post("/api/policy/preview", json={
                "purity_attr_mode": "dual_track",
                "purity_filter_enabled": True,
                "purity_threshold": 15,
                "attribute_filter_enabled": True,
                "attribute_require_residential": True,
                "attribute_forbid_broadcast": True,
                "attribute_group_enabled": True,
            })
            self.assertEqual(pv.status_code, 200)
            pv_data = pv.json()
            self.assertTrue(pv_data["has_baseline"])
            self.assertEqual(pv_data["current_published_count"], 2)
            self.assertEqual(pv_data["projected_published_count"], 1)
            self.assertEqual(pv_data["removed_nodes"], ["🇯🇵 HighDc"])

            # POST /api/exit-attributes/clear-preview + clear
            cp = client.post("/api/exit-attributes/clear-preview", json={"scope": "ip", "ip": "8.8.8.20"}).json()
            self.assertEqual(cp["affected_score_rows"], 1)
            self.assertEqual(cp["affected_attribute_rows"], 1)

            cl = client.post("/api/exit-attributes/clear", json={"scope": "ip", "ip": "8.8.8.20"}).json()
            self.assertTrue(cl["ok"])
            self.assertEqual(cl["cleared_scores"], 1)
            self.assertEqual(cl["cleared_attributes"], 1)
            after = client.get("/api/exit-attributes").json()
            self.assertEqual(after["total"], 2)

    def test_preview_uses_recorded_limit_evidence_across_filter_changes(self):
        self.cfg.data.update(attribute_filter_enabled=False, purity_filter_enabled=False,
                             purity_keep_unscored_on_rate_limit=False)
        coord = ExitProbeCoordinator(None, None)
        limited = coord.probe_dual("8.8.8.1", lambda: {"rate_limited": True, "measured": False})
        self.assertTrue(limited["rate_limited"])
        samples = {
            "limited": limited,
            "cooldown": dict(exit_ip="8.8.8.2", score_cooldown={"seconds": 5, "rate_limited": True}),
            "ordinary": dict(exit_ip="8.8.8.3", score_cooldown={"seconds": 5, "rate_limited": False}),
            "mismatch": dict(exit_ip="8.8.8.4", rate_limited=True, purity_ip_mismatch=True),
            "high": dict(exit_ip="8.8.8.5", rate_limited=True, score=90),
        }
        nodes = [dict(name=name, type="ss", server=f"10.0.{i}.1", port=443)
                 for i, name in enumerate(samples)]
        records = {dedup_key(p): dict(samples[p["name"]], connected=True, fixed_exit=True) for p in nodes}
        db = telemetry_path(self.cfg.path)
        for prior_filter in (False, True):
            self.cfg.data["purity_filter_enabled"] = prior_filter
            rec = DecisionRecorder(self.cfg, kind="full")
            for p in nodes:
                record = records[dedup_key(p)]
                rec.record_probe(p, record)
                if prior_filter:
                    rec.record_rejection(p, "purity_filter", record=record)
                else:
                    rec.record_winner(p, record)
            self.assertTrue(rec.flush({}, ok=True))
            with closing(sqlite3.connect(db)) as conn:
                evidence = dict(conn.execute(
                    "SELECT display_name, score_rate_limited FROM publish_decisions WHERE run_id=?",
                    (rec.run_id,)))
            self.assertEqual(evidence, {"limited": 1, "cooldown": 1, "ordinary": 0, "mismatch": 0, "high": 1})
            for enabled, keep in ((True, True), (True, False), (False, False)):
                draft = dict(purity_filter_enabled=enabled, purity_keep_unscored_on_rate_limit=keep)
                projected = preview_policy_diff(db, self.cfg, draft)
                cfg = Config(data={**self.cfg.data, **draft}, path=self.cfg.path)
                actual, _ = filter_by_purity(cfg, nodes, records)
                self.assertEqual(projected["projected_published_count"], len(actual))
                self.assertEqual(projected["groups"][0]["projected_count"], 0)
                if enabled and keep:
                    self.assertEqual({p["name"] for p in actual}, {"limited", "cooldown"})
                    self.assertIsNone(projected["guard_warning"])
                    if prior_filter:
                        self.assertCountEqual(projected["added_nodes"], ["limited", "cooldown"])

    def test_legacy_preview_estimates_until_new_decisions_store_evidence(self):
        self.cfg.data.update(attribute_filter_enabled=False, purity_filter_enabled=False)
        nodes = [dict(name=f"node{i}", type="ss", server=f"10.3.{i}.1", port=443) for i in (1, 2)]
        record = dict(exit_ip="8.8.4.4", connected=True, rate_limited=True, fixed_exit=True)
        db = telemetry_path(self.cfg.path)
        draft = dict(purity_filter_enabled=True, purity_keep_unscored_on_rate_limit=True,
                     exit_dedup_mode="entry_subnet")

        def write_run():
            recorder = DecisionRecorder(self.cfg, kind="full")
            recorder.record_winner(nodes[0], record)
            recorder.record_rejection(nodes[1], "exit_dedup", record=record, standby_rank=1)
            self.assertTrue(recorder.flush({}, ok=True))
            return recorder.run_id

        old = write_run()
        with closing(sqlite3.connect(db)) as conn:
            conn.execute("ALTER TABLE publish_decisions DROP COLUMN score_rate_limited")
            conn.execute("ALTER TABLE publish_decisions DROP COLUMN entry_group_id")
        legacy = preview_policy_diff(db, self.cfg, draft)
        self.assertIn("限流", legacy["guard_warning"])
        self.assertIn("估算", legacy["guard_warning"])
        current = write_run()
        with closing(sqlite3.connect(db)) as conn:
            self.assertIsNone(conn.execute(
                "SELECT score_rate_limited FROM publish_decisions WHERE run_id=?", (old,)).fetchone()[0])
            tokens = {r[0] for r in conn.execute(
                "SELECT entry_group_id FROM publish_decisions WHERE run_id=?", (current,))}
        self.assertEqual(len(tokens), 2)
        for token in tokens:
            self.assertRegex(token, r"^[0-9a-f]{32}$")
        preview = preview_policy_diff(db, self.cfg, draft)
        self.assertEqual(preview["projected_published_count"], 2)
        self.assertEqual(preview["added_nodes"], ["node2"])
        self.assertIsNone(preview["guard_warning"])

    def test_preview_replays_hashed_subnets_and_probe_quality(self):
        self.cfg.data.update(exit_dedup_mode="entry_subnet", attribute_filter_enabled=False)
        nodes = [dict(name=name, type="ss", server=ip, port=443) for name, ip in (
            ("slow", "10.2.1.1"), ("fast", "10.2.1.2"), ("other", "10.2.2.1"))]
        records = {dedup_key(p): dict(exit_ip="8.8.4.4", connected=True, fixed_exit=True,
                                      connectivity_attempts=3, connectivity_successes=3, delay_ms=delay)
                   for p, delay in zip(nodes, (20, 10, 40))}
        decisions = {}
        winners = best_per_exit(nodes, records, [], decisions_out=decisions, dedup_mode="entry_subnet")
        recorder = DecisionRecorder(self.cfg, kind="full")
        for p in nodes:
            meta = decisions[config_id(p)]
            record = records[dedup_key(p)]
            recorder.record_probe(p, record)
            if p in winners:
                recorder.record_winner(p, record, tie_meta=meta)
            else:
                recorder.record_rejection(p, "exit_dedup", "duplicate", record=record,
                                          exit_group_key=meta["exit_group_key"], standby_rank=meta["standby_rank"])
        recorder.flush({}, ok=True)
        db = telemetry_path(self.cfg.path)
        with closing(sqlite3.connect(db)) as conn:
            for (key,) in conn.execute("SELECT exit_group_key FROM publish_decisions"):
                self.assertNotIn("10.2.", key)
        for mode, limit in (("entry_subnet", 1), ("exit_protocol", 2), ("exit_protocol", 1)):
            projected = preview_policy_diff(db, self.cfg, {"exit_dedup_mode": mode, "exit_dedup_max_per_exit": limit})
            actual = best_per_exit(nodes, records, [], dedup_mode=mode, max_per_exit=limit)
            self.assertEqual(projected["projected_published_count"], len(actual))
            self.assertEqual(projected["removed_nodes"], [p["name"] for p in winners if p not in actual])
            self.assertEqual(projected["added_nodes"], [])
            self.assertEqual(projected["groups"][0]["projected_count"], 0)
        client = TestClient(web.app)
        self.addCleanup(client.close)
        client.auth = (web.ADMIN_USER, "pw")
        client.headers["X-Requested-With"] = "XMLHttpRequest"
        with patch.object(web, "CFG", self.cfg), patch.object(web, "STATE", self.state), patch.object(web, "_admin_password", "pw"):
            response = client.post("/api/policy/preview", json={})
            one = client.post("/api/policy/preview", json={"exit_dedup_mode": "exit_protocol"})
            all_nodes = client.post("/api/policy/preview", json={"exit_dedup_enabled": False})
            invalid = client.post("/api/policy/preview", json={"exit_dedup_max_per_exit": 0})
        self.assertEqual(one.json()["projected_published_count"], 1)
        self.assertEqual(all_nodes.json()["projected_published_count"], 3)
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["projected_published_count"], len(winners))

    def test_preview_uses_exact_entry_groups_and_handles_legacy_database(self):
        rec = DecisionRecorder(self.cfg, kind="full")
        self.cfg.data["attribute_filter_enabled"] = False
        for exit_ip, servers in (
            ("1.1.1.1", ["8.8.4.1", "8.8.4.2", "8.8.8.1"]),
            ("1.0.0.1", ["2001:db8:1::1", "2001:db8:1::2", "2001:db8:2::1"]),
        ):
            record = {"exit_ip": exit_ip, "score": 5}
            for rank, server in enumerate(servers):
                proxy = {"name": f"{exit_ip}-{rank}", "type": "vless", "server": server, "port": 443}
                if rank == 0:
                    key = "vless|1.1.1.1|v4:8.8.4.0/24" if server == "8.8.4.1" else None
                    rec.record_winner(proxy, record, tie_meta={"exit_group_key": key})
                else:
                    rec.record_rejection(proxy, "exit_dedup", record=record, standby_rank=rank)
        rec.flush({"total_in": 6, "proxies_out": 2}, ok=True)
        db = telemetry_path(self.cfg.path)
        subnet = {"exit_dedup_mode": "entry_subnet"}
        for draft in (subnet, {"exit_dedup_max_per_exit": 2}):
            result = preview_policy_diff(db, self.cfg, draft)
            self.assertCountEqual(result["added_nodes"], ["1.1.1.1-2", "1.0.0.1-2"])
            self.assertIsNone(result["guard_warning"])
        with closing(sqlite3.connect(db)) as conn:
            ids = conn.execute("SELECT DISTINCT entry_group_id FROM publish_decisions").fetchall()
            self.assertEqual(len(ids), 4)
            for (entry_id,) in ids:
                self.assertRegex(entry_id, r"^[0-9a-f]{32}$")
            key, entry_id = conn.execute(
                "SELECT exit_group_key, entry_group_id FROM publish_decisions WHERE exit_group_key IS NOT NULL"
            ).fetchone()
            self.assertEqual(key, f"vless|1.1.1.1|{entry_id}")
            conn.execute("ALTER TABLE publish_decisions DROP COLUMN entry_group_id")
        self.assertIn("入口分组", preview_policy_diff(db, self.cfg, subnet)["guard_warning"])
        with closing(init_db(db)) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM publish_decisions").fetchone()[0], 6)
            conn.execute("UPDATE publish_decisions SET exit_group_key = 'vless|' || exit_ip || '|v4:8.8.4.0/24'")
            conn.commit()
        legacy = preview_policy_diff(db, self.cfg, subnet)
        self.assertEqual(legacy["projected_published_count"], 2)
        self.assertIsNone(legacy["guard_warning"])

    def test_preview_policy_diff_supports_exit_dedup_mode_and_max_per_exit(self):
        rec = DecisionRecorder(self.cfg, kind="full", mode="dual_track")
        p_a1 = {"name": "🇺🇸 A1", "type": "vless", "server": "gz1.airport-a.com", "port": 443}
        p_a2 = {"name": "🇺🇸 A2", "type": "vless", "server": "gz2.airport-a.com", "port": 444}
        p_b1 = {"name": "🇺🇸 B1", "type": "vless", "server": "hk1.airport-b.com", "port": 445}
        base_meta = {"exit_ip": "1.1.1.10", "fixed_exit": True, "country": "US",
                     "score": 8, "attr_status": "valid", "is_residential": True, "is_broadcast": False}
        rec.record_winner(p_a1, base_meta, assigned_groups=["🎯 纯净优选"],
                          tie_meta={"exit_group_key": "vless|1.1.1.10", "standby_rank": 0})
        rec.record_rejection(p_a2, "exit_dedup", "同出口同协议重复", record=base_meta,
                             exit_group_key="vless|1.1.1.10", standby_rank=1)
        rec.record_rejection(p_b1, "exit_dedup", "同出口同协议重复", record=base_meta,
                             exit_group_key="vless|1.1.1.10", standby_rank=2)
        rec.flush({"total_in": 3, "proxies_out": 1}, ok=True)

        db = telemetry_path(self.cfg.path)
        pv_default = preview_policy_diff(db, self.cfg, {})
        self.assertEqual(pv_default["current_published_count"], 1)
        self.assertEqual(pv_default["projected_published_count"], 1)
        self.assertEqual(pv_default["added_nodes"], [])

        pv_subnet = preview_policy_diff(db, self.cfg, {"exit_dedup_mode": "entry_subnet"})
        self.assertEqual(pv_subnet["projected_published_count"], 2)
        self.assertEqual(pv_subnet["added_nodes"], ["🇺🇸 B1"])

        pv_multi = preview_policy_diff(db, self.cfg, {
            "exit_dedup_mode": "exit_protocol",
            "exit_dedup_max_per_exit": 2,
        })
        self.assertEqual(pv_multi["projected_published_count"], 2)
        # Prioritizes distinct entry_route_group (B1 over A2).
        self.assertEqual(pv_multi["added_nodes"], ["🇺🇸 B1"])


if __name__ == "__main__":
    unittest.main()
