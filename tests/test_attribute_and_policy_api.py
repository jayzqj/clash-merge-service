"""Wave 2 tests: attribute_filter, attribute group, /api/exit-attributes*, /api/policy/preview, and legacy config compatibility."""
from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import web
from app.attribute_filter import ATTRIBUTE_GROUP_NAME, add_attribute_group, filter_by_attributes
from app.attribute_store import ExitAttributeStore
from app.config import Config, DEFAULTS
from app.decision_store import DecisionRecorder
from app.ippure_parser import parse_ippure_dual
from app.merge import dedup_key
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


if __name__ == "__main__":
    unittest.main()
