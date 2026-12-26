"""Phase 02 tests: telemetry.sqlite3, fault isolation, retention, nodes API, and zero secret leak."""
from __future__ import annotations

import copy
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import yaml
from fastapi.testclient import TestClient

from app import fetcher, web
from app.config import Config, DEFAULTS
from app.decision_store import DecisionRecorder, get_node_detail, query_nodes, telemetry_path
from app.fixed_exit import IPQUERY, SITES, ExitHistory, sample_exit
from app.merge import config_id, dedup_key
from app.pipeline import ServiceState, reapply_rules, run_pipeline
from app.progress import RunProgress
from app.purity import MihomoChecker, retest_node

SECRET_PW = "SECRET_PW_991"
SECRET_UUID = "SECRET-UUID-882"
SECRET_PRIVKEY = "SECRET_PRIVKEY_773"
SECRET_SUB_TOKEN = "SECRET_SUB_TOKEN_664"
SECRET_HOOK = "SECRET_HOOK_555"

MINIMAL_INI = (
    "[custom]\n"
    "custom_proxy_group=🚀 手动选择`select`[]DIRECT`.*\n"
    "custom_proxy_group=🤖 国外AI`select`[]🚀 手动选择`.*\n"
    "ruleset=🎯 全球直连,[]FINAL\n"
)


class DecisionStoreAndNodesApiTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.out_path = self.root / "output" / "output.yaml"
        self.cfg = Config(
            data={
                **copy.deepcopy(DEFAULTS),
                "subscriptions": [{
                    "id": "sub-alpha",
                    "name": "Alpha Sub",
                    "url": f"https://sub.example.invalid/feed?token={SECRET_SUB_TOKEN}",
                    "enabled": True,
                }],
                "wechat_webhook": f"https://hook.example.invalid/send?key={SECRET_HOOK}",
                "ini_url": "https://ini.example.invalid/rules.ini",
                "output_path": str(self.out_path),
                "mihomo_workdir": str(self.root),
                "notify_enabled": False,
                "included_countries": ["US", "JP", "SG"],
                "purity_attr_mode": "shadow",
                "decision_retention_runs": 5,
            },
            path=self.root / "config.json",
        )
        self.state = ServiceState()

    def _dump_sqlite_text(self, db_path: Path) -> str:
        conn = sqlite3.connect(str(db_path))
        try:
            parts = []
            tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
            for tbl in tables:
                rows = conn.execute(f"SELECT * FROM {tbl}").fetchall()
                parts.append(json.dumps(rows, ensure_ascii=False, default=str))
            return "\n".join(parts)
        finally:
            conn.close()

    def test_hot_check_routes_use_last_complete_matching_scan(self):
        winner = dict(name="US winner", type="ss", server="one.invalid", port=443)
        standby = dict(winner, name="US standby", port=444)
        front = dict(winner, name="US front", port=445)
        first = DecisionRecorder(self.cfg)
        first.scan_digest = "scan-a"
        first.record_winner(winner, {}, front_config_id=config_id(front))
        first.record_rejection(standby, "exit_dedup", record={}, standby_rank=1)
        self.assertTrue(first.flush({}, ok=True))

        reader = DecisionRecorder(self.cfg)
        reader.scan_digest = "scan-a"
        self.assertEqual(reader.previous_winner_routes(), {config_id(winner): config_id(front)})
        self.assertEqual(reader.previous_winners(), {config_id(winner)})
        expected = {config_id(p) for p in (winner, standby, front)}
        for report in ({"hot_check": True}, {"sources_failed": ["offline"]},
                       {"sources_cache_fallback": ["cached"]}, {"early_finish": True}):
            rec = DecisionRecorder(self.cfg)
            rec.scan_digest = "scan-a"
            rec.record_winner(standby, {})
            self.assertTrue(rec.flush(report, ok=True))
            self.assertEqual(reader.previous_winner_routes(), {config_id(standby): None})
            self.assertEqual(reader.hot_check_ids(3600), expected)
        self.assertEqual(reader.hot_check_ids(0), set())
        reader.scan_digest = "scan-b"
        self.assertEqual(reader.hot_check_ids(3600), set())

    def test_source_counts_match_filtered_tabs_across_aliases_and_pages(self):
        rec = DecisionRecorder(self.cfg, kind="full", mode="shadow")
        shared = {"name": "JP one", "type": "http", "server": "a.example.com", "port": 443}
        other = dict(shared, name="JP two", port=444)
        rec.record_source_refs([("alpha", [shared, dict(shared, name="alias"), other]), ("beta", [shared])])
        rec.record_rejection(shared, "connectivity", record={"attr_status": "ip_mismatch"})
        rec.record_rejection(other, "connectivity", record={"attr_status": "partial"})
        self.assertTrue(rec.flush({"total_in": 4}, ok=True, publish_version=None))
        db = telemetry_path(self.cfg.path)
        result = query_nodes(db, role="winner", source_id="beta", size=1)
        self.assertEqual(result["total"], 0)
        counts = {row["source_id"]: row for row in result["facets"]["by_source"]}
        self.assertEqual(counts["alpha"]["all"], 2)
        self.assertEqual(counts["beta"]["all"], 1)
        self.assertEqual(counts["alpha"]["ip_mismatch"], 1)
        self.assertEqual(counts["alpha"]["attr_incomplete"], 1)
        self.assertEqual(query_nodes(db)["total"], 2)
        self.assertEqual(query_nodes(db, q="two", source_id="beta")["facets"]["by_role"]["all"], 0)
        for source, row in counts.items():
            for role in result["facets"]["by_role"]:
                tab = query_nodes(db, role=role, source_id=source)
                self.assertEqual(len(tab["items"]), row[role])
                self.assertEqual(tab["facets"]["by_role"][role], row[role])

    def test_ipquery_observation_and_network_source_are_visible_on_nodes(self):
        recorder = DecisionRecorder(self.cfg, kind="full", mode="shadow")
        node = {"name": "JP", "type": "http", "server": "jp.example.com", "port": 443}
        recorder.register_proxy(node, source_id="sub-alpha")
        record = {"connected": True, "exit_ip": "1.1.1.1", "exit_ip_sites": {"1.1.1.1": [IPQUERY]},
                  "network_source": "ipquery", "asn": 13335, "attr_status": "ip_mismatch"}
        recorder.record_probe(node, record)
        recorder.record_winner(node, record)
        self.assertTrue(recorder.flush({"total_in": 1}, ok=True, publish_version=None))
        db = telemetry_path(self.cfg.path)
        detail = get_node_detail(db, config_id(node))
        self.assertEqual(detail["exit"]["observations"][0]["source_group"], "ipquery")
        self.assertEqual(detail["attributes"]["network_source"], "ipquery")
        self.assertEqual(query_nodes(db, asn=13335)["items"][0]["network_source"], "ipquery")

    def test_retest_uses_original_front_and_preserves_run_evidence(self):
        rec = DecisionRecorder(self.cfg, kind="full", mode="shadow")
        node = {"name": "JP", "type": "http", "server": "jp.example.com", "port": 443, "password": SECRET_PW}
        front = {"name": "front", "type": "vless", "server": "a.example.com", "port": 443, "uuid": SECRET_UUID}
        skipped = dict(front, name="skipped", port=555)
        rec.record_source_refs([("alpha", [node, front, skipped])])
        rec.record_probe(node, {"connected": False, "connectivity_attempts": 3}, front_chain_cids=[config_id(front)])
        rec.record_rejection(node, "connectivity")
        rec.record_probe(front, {"connected": True, "connectivity_attempts": 3, "delay_ms": 428})
        rec.record_winner(front, {})
        rec.record_probe(skipped, {"connected": True, "connectivity_skipped": True})
        rec.record_winner(skipped, {})
        self.assertTrue(rec.flush({}, ok=True))
        db = telemetry_path(self.cfg.path)
        before = query_nodes(db)["items"]
        rows = {r["display_name"]: r for r in before}
        self.assertEqual(rows["front"]["delay_ms"], 428)
        self.assertIs(rows["JP"]["connectivity_passed"], False)
        self.assertIsNone(rows["skipped"]["connectivity_passed"])
        self.out_path.parent.mkdir(exist_ok=True)
        self.out_path.write_text(yaml.safe_dump({"proxies": [front]}))
        snapshot = self.root / "node-review" / "latest.json"
        snapshot.parent.mkdir(exist_ok=True)
        snapshot.write_text(json.dumps({"rows": [{"proxy": node}]}))
        url = f"/api/nodes/{config_id(node)}/retest?run_id={rec.run_id}"
        with TestClient(web.app, headers={"X-Requested-With": "XMLHttpRequest"}) as client, \
                patch.object(web, "CFG", self.cfg), patch.object(web, "_admin_password", "pw123"), \
                patch("app.api_nodes.retest_node", return_value={"connected": True, "delay_ms": 320, "targets": []}) as probe:
            self.assertEqual(client.post(url).status_code, 401)
            client.auth = (web.ADMIN_USER, "pw123")
            response = client.post(url)
            self.assertEqual(response.json()["delay_ms"], 320)
            self.assertNotIn(SECRET_PW, response.text)
            probe.assert_called_once_with(self.cfg, node, front)
            self.assertEqual(query_nodes(db)["items"], before)
            self.out_path.write_text(yaml.safe_dump({"proxies": [dict(front, uuid="other")]}))
            self.assertEqual(client.post(url).status_code, 409)
            snapshot.write_text(json.dumps({"rows": [{"proxy": dict(node, password="other")}]}))
            self.assertEqual(client.post(url).status_code, 404)
            self.assertEqual(probe.call_count, 1)

    def test_retest_backend_identity_and_disabled_default_keyword(self):
        from fastapi import HTTPException
        from app.api_nodes import _retest_chain
        from app.purity import build_mihomo_config

        front = dict(name="入口", type="vless", server="front.invalid", port=443)
        node = dict(name="静态", type="socks5", server="gateway.invalid", port=1080)
        detail = {"node": {"config_id": config_id(node), "display_name": node["name"],
                           "decision_role": "winner"},
                  "sources": [{"source_id": "sub-alpha", "alias_name": node["name"]}]}
        self.cfg.data["backend_keywords"] = []
        configs = []

        def start(checker, proxies):
            target = checker.check_front
            configs.append(build_mihomo_config(
                proxies, target["name"] if target else None, 1, 2,
                backend_keywords=checker.backend_keywords, backend_keys=checker.backend_keys))
            checker.proc = SimpleNamespace(poll=lambda: None)
            checker.connection_samples[node["name"]] = {"connectivity_targets": []}
            return True

        with patch("app.api_nodes._snapshot_proxies", return_value=[node, front]), \
                patch.object(MihomoChecker, "start", start), patch.object(MihomoChecker, "stop"), \
                patch.object(MihomoChecker, "check_connection", return_value=10):
            retest_node(self.cfg, *_retest_chain(self.cfg, detail))
            self.assertNotIn("dialer-proxy", configs[-1]["proxies"][0])
            for by_source in (True, False):
                self.cfg.subscriptions[0]["backend"] = by_source
                self.cfg.data["backend_keywords"] = [] if by_source else ["住宅"]
                detail["sources"][0]["alias_name"] = "原名" if by_source else "住宅出口"
                with self.assertRaises(HTTPException) as error:
                    _retest_chain(self.cfg, detail)
                self.assertEqual(error.exception.status_code, 409)
                detail["probe"] = {"front_chain": [config_id(front)]}
                retest_node(self.cfg, *_retest_chain(self.cfg, detail))
                self.assertEqual(configs[-1]["proxies"][0]["dialer-proxy"], front["name"])
                detail.pop("probe")
            detail["node"]["front_config_id"] = config_id(front)
            self.cfg.data["backend_keywords"] = []
            self.assertEqual(_retest_chain(self.cfg, detail), (node, front))
            detail["node"]["front_config_id"] = config_id(node)
            with self.assertRaises(HTTPException) as error:
                _retest_chain(self.cfg, detail)
            self.assertEqual(error.exception.status_code, 409)

    async def test_rejected_imported_backend_keeps_source_role_after_rename_and_source_edit(self):
        back = dict(name="US home", type="socks5", server="home.example.com", port=1080)
        ordinary = dict(back, name="US normal", port=1081)
        imported = dict(back, **{"dialer-proxy": "PRIVATE_IMPORTED_TARGET"})
        self.cfg.subscriptions[0]["min_nodes"] = 1
        body = yaml.safe_dump({"proxies": [ordinary, imported]}).encode()
        with (patch("app.fetcher.read_body", return_value=({}, body)),
              patch("app.pipeline.fetch_text_cached", return_value=(MINIMAL_INI, False)),
              patch.object(MihomoChecker, "_run_stage", return_value={
                  dedup_key(ordinary): {"connected": False, "measured": False, "score": None},
              }) as stage,
              patch("app.pipeline._write_output", new=AsyncMock())):
            report = await run_pipeline(self.cfg, self.state, manual=True)
        self.assertTrue(report["ok"], report)
        self.assertEqual(stage.call_args.args[0], [ordinary])
        self.assertEqual(report["backend_fronts_tried"], 0)
        db = telemetry_path(self.cfg.path)
        detail = get_node_detail(db, config_id(back))
        self.assertEqual(detail["node"]["decision_role"], "rejected")
        self.assertEqual(detail["probe"]["front_chain"], [])
        self.assertIs(detail["sources"][0]["requires_front"], True)
        self.assertIs(get_node_detail(db, config_id(ordinary))["sources"][0]["requires_front"], False)
        self.assertNotIn("PRIVATE_IMPORTED_TARGET", self._dump_sqlite_text(db))

        snapshot = self.root / "node-review" / "latest.json"
        review = json.loads(snapshot.read_bytes())
        for row in review["rows"]:
            self.assertNotIn("dialer-proxy", row["proxy"])
            row["proxy"]["name"] = "renamed"
        snapshot.write_text(json.dumps(review), encoding="utf-8")
        self.cfg.subscriptions[0].update(url="https://changed.invalid/feed", name="new", backend=False)
        client = TestClient(web.app, headers={"X-Requested-With": "XMLHttpRequest"})
        self.addCleanup(client.close)
        client.auth = (web.ADMIN_USER, "pw123")
        with (patch.object(web, "CFG", self.cfg), patch.object(web, "_admin_password", "pw123"),
              patch("app.api_nodes.retest_node", return_value={"connected": True}) as probe):
            run_id = detail["run_id"]
            response = client.post(f"/api/nodes/{config_id(back)}/retest?run_id={run_id}")
            self.assertEqual(response.status_code, 409, response.text)
            probe.assert_not_called()
            self.cfg.subscriptions[0]["backend"] = True
            response = client.post(f"/api/nodes/{config_id(ordinary)}/retest?run_id={run_id}")
            self.assertEqual(response.status_code, 200, response.text)
            probe.assert_called_once_with(self.cfg, ordinary, None)

    def test_legacy_source_roles_read_before_and_after_migration(self):
        from fastapi import HTTPException
        from app.api_nodes import _retest_chain

        node = dict(name="US home", type="socks5", server="home.example.com", port=1080)
        old = DecisionRecorder(self.cfg)
        old.register_proxy(node, source_id="sub-alpha")
        old.record_rejection(node, "connectivity")
        self.assertTrue(old.flush({}, ok=True))
        db = telemetry_path(self.cfg.path)
        conn = sqlite3.connect(db)
        try:
            conn.execute("ALTER TABLE source_refs DROP COLUMN requires_front")
        finally:
            conn.close()
        self.cfg.subscriptions[0]["backend"] = True
        with patch("app.api_nodes._snapshot_proxies", return_value=[node]):
            detail = get_node_detail(db, config_id(node), run_id=old.run_id)
            self.assertIsNone(detail["sources"][0]["requires_front"])
            with self.assertRaises(HTTPException) as error:
                _retest_chain(self.cfg, detail)
            self.assertEqual(error.exception.status_code, 409)
        current = DecisionRecorder(self.cfg)
        current.register_proxy(node, source_id="sub-alpha", requires_front=True)
        current.record_rejection(node, "connectivity")
        self.assertTrue(current.flush({}, ok=True))
        legacy = get_node_detail(db, config_id(node), run_id=old.run_id)
        self.assertIsNone(legacy["sources"][0]["requires_front"])
        updated = get_node_detail(db, config_id(node), run_id=current.run_id)
        self.assertIs(updated["sources"][0]["requires_front"], True)

    def test_retest_backend_evidence_reaches_mihomo_config(self):
        self.cfg.subscriptions[0]["backend"] = True
        self.cfg.data["backend_keywords"] = ["ISP"]
        front = dict(name="front", type="socks5", server="front.example.com", port=443)
        back = dict(name="US home", type="socks5", server="home.example.com", port=1080)
        keyword = dict(back, name="JP isp", port=1081)
        self.out_path.parent.mkdir()
        self.out_path.write_text(yaml.safe_dump({"proxies": [front, back, keyword]}))
        rec = DecisionRecorder(self.cfg)
        rec.record_source_refs([("sub-alpha", [back]), ("other", [front, keyword])])
        rec.record_winner(back, {}, front_config_id=config_id(front))
        rec.record_probe(keyword, {}, front_chain_cids=[config_id(front)])
        rec.record_winner(keyword, {})
        self.assertTrue(rec.flush({}, ok=True))
        configs = []

        def launch(args, **kwargs):
            configs.append(yaml.safe_load(Path(args[2]).read_bytes()))
            return SimpleNamespace(poll=lambda: None)

        client = TestClient(web.app, headers={"X-Requested-With": "XMLHttpRequest"})
        self.addCleanup(client.close)
        with (patch.object(web, "CFG", self.cfg), patch.object(web, "_admin_password", "pw123"),
              patch("app.purity.shutil.which", return_value="mihomo"),
              patch("app.purity.start_process", side_effect=launch), patch("app.purity.stop_process"),
              patch("app.purity.httpx.get", return_value=SimpleNamespace(status_code=200)),
              patch.object(MihomoChecker, "_wait_for_exit_listeners"),
              patch.object(MihomoChecker, "confirm_http_success", side_effect=lambda url, names: set(names)),
              patch("app.purity.STOPPING.wait", return_value=False),
              patch.object(MihomoChecker, "_probe_once", return_value=45)):
            client.auth = (web.ADMIN_USER, "pw123")
            for node in (back, keyword):
                response = client.post(f"/api/nodes/{config_id(node)}/retest?run_id={rec.run_id}")
                self.assertEqual(response.status_code, 200, response.text)
                target, hop = configs[-1]["proxies"]
                self.assertEqual(target["server"], node["server"])
                self.assertEqual(target["dialer-proxy"], hop["name"])
                self.assertEqual(hop["server"], front["server"])

    def test_retest_missing_or_conflicting_front_never_probes_directly(self):
        self.cfg.subscriptions[0]["backend"] = True
        self.cfg.data["backend_keywords"] = ["住宅"]
        back = dict(name="US", type="socks5", server="home.example.com", port=1080)
        keyword = dict(back, name="住宅", port=1081)
        imported = dict(back, name="import", port=1082, **{"dialer-proxy": "front"})
        conflict = dict(back, name="conflict", port=1083)
        front = dict(back, name="front", port=1084)
        nodes = [back, keyword, imported, conflict, front]
        self.out_path.parent.mkdir()
        self.out_path.write_text(yaml.safe_dump({"proxies": nodes}))
        rec = DecisionRecorder(self.cfg)
        rec.record_source_refs([("sub-alpha", [back]), ("other", nodes[1:])])
        rec.record_probe(conflict, {}, front_chain_cids=[config_id(front)])
        for node in nodes:
            rec.record_winner(node, {}, front_config_id=config_id(back) if node == conflict else None)
        self.assertTrue(rec.flush({}, ok=True))
        client = TestClient(web.app, headers={"X-Requested-With": "XMLHttpRequest"})
        self.addCleanup(client.close)
        with (patch.object(web, "CFG", self.cfg), patch.object(web, "_admin_password", "pw123"),
              patch("app.api_nodes.retest_node") as probe):
            client.auth = (web.ADMIN_USER, "pw123")
            for node in nodes[:-1]:
                response = client.post(f"/api/nodes/{config_id(node)}/retest?run_id={rec.run_id}")
                self.assertEqual(response.status_code, 409, node["name"])
            probe.assert_not_called()

    async def test_reapply_records_pinned_front_for_retest(self):
        front = dict(name="US front", type="socks5", server="front.example.com", port=443)
        back = dict(name="US home", type="socks5", server="home.example.com", port=1080,
                    **{"dialer-proxy": front["name"]})
        self.out_path.parent.mkdir()
        self.out_path.write_text(yaml.safe_dump({"proxies": [front, back]}))
        with (patch("app.pipeline.fetch_text_cached", new=AsyncMock(return_value=(MINIMAL_INI, False))),
              patch("app.pipeline._write_output", new=AsyncMock())):
            report = await reapply_rules(self.cfg, self.state)
        self.assertTrue(report["ok"], report)
        detail = get_node_detail(telemetry_path(self.cfg.path), config_id(back))
        self.assertEqual(detail["node"]["front_config_id"], config_id(front))

    def test_reapplied_scores_show_the_preceding_scan_only_for_the_same_route_and_exit(self):
        db = telemetry_path(self.cfg.path)
        nodes = [dict(name=f"JP {port}", type="vless", server="test.invalid", port=port)
                 for port in range(443, 447)]
        ip = "104.28.165.132"
        scan = DecisionRecorder(self.cfg, run_id="scan")
        scan.started_at = "2026-12-26T13:36:35+08:00"
        scan.record_source_refs([("test", nodes + [dict(nodes[0], name="alias")])])
        for index, proxy in enumerate(nodes):
            rec = dict(exit_ip=ip, connected=True, delay_ms=12, dynamic_exit_passed=True,
                       country="US", purity_ip_mismatch=True, connectivity_attempts=3)
            if index == 1:
                rec.update(purity_ip_mismatch=False, attr_status="valid", score=17,
                           is_residential=True, is_broadcast=False, asn=12345, network_source="ippure")
            scan.record_probe(proxy, rec)
            scan.record_winner(proxy, rec)
        self.assertTrue(scan.flush({}, ok=True))
        for name in ("reapply1", "reapply2"):
            refresh = DecisionRecorder(self.cfg, kind="reapply", run_id=name)
            refresh.started_at = "2026-12-26T16:19:08+08:00"
            for index, proxy in enumerate(nodes):
                rec = dict(exit_ip="104.28.165.133" if index == 2 else ip, score=95, score_source="expired_cache")
                refresh.record_winner(dict(proxy, name="95% " + proxy["name"]), rec,
                                      assigned_groups=["new"], front_config_id="different" if index == 3 else None)
            self.assertTrue(refresh.flush({}, ok=True))

        later = DecisionRecorder(self.cfg, run_id="later")
        later.started_at = "2026-12-26T17:00:00+08:00"
        later.record_winner(nodes[0], {"exit_ip": ip, "fixed_exit": True, "attr_status": "valid"})
        self.assertTrue(later.flush({}, ok=True))

        rows = query_nodes(db, run_id=refresh.run_id, role="ip_mismatch", score_min=95, source_id="test")
        self.assertEqual(rows["total"], 1)
        self.assertEqual(rows["facets"]["by_source"][0]["all"], 2)
        self.assertEqual(rows["facets"]["by_role"]["attr_incomplete"], 0)
        item, = rows["items"]
        self.assertEqual((item["exit_status"], item["delay_ms"], item["source_count"]), ("dynamic", 12, 1))
        self.assertEqual((item["purity_source"], item["purity_score"]), ("expired_cache", 95))
        detail = get_node_detail(db, config_id(nodes[0]), run_id=refresh.run_id)
        self.assertEqual(detail["evidence_started_at"], scan.started_at)
        self.assertEqual(detail["attributes"]["status"], "ip_mismatch")
        self.assertEqual(detail["exit"]["observations"][-1]["status"], "ip_mismatch")
        self.assertEqual(detail["node"]["assigned_groups"], ["new"])
        self.assertEqual(detail["purity"]["fraud_score"], 95)
        self.assertEqual(len(detail["sources"]), 2)
        valid = query_nodes(db, run_id=refresh.run_id, is_residential="true", country="US", asn=12345)
        self.assertEqual(valid["total"], 1)
        self.assertEqual(valid["items"][0]["purity_score"], 95)
        for proxy in nodes[2:]:
            other = get_node_detail(db, config_id(proxy), run_id=refresh.run_id)
            self.assertIsNone(other["evidence_started_at"])
            self.assertIsNone(other["probe"])
            self.assertIsNone(other["attributes"]["status"])
            self.assertEqual(other["exit"]["exit_status"], "not_probed")
            self.assertEqual(other["sources"], [])
        self.assertIsNone(get_node_detail(db, config_id(nodes[0]), run_id=scan.run_id)["purity"]["fraud_score"])

    def test_retest_isolated_median_fallback_failure_and_cleanup(self):
        node = {"name": "JP", "type": "anytls", "server": "jp.example.com", "port": 443}
        self.cfg.data.update(connectivity_rounds=3, connectivity_enabled=False)
        workdirs = []

        def start(checker, proxies):
            self.assertEqual(proxies, [node])
            self.assertNotEqual(checker.controller_port, checker.mixed_port)
            self.assertTrue(checker.cfg.connectivity_enabled)
            self.assertNotEqual(checker.workdir, self.root)
            workdirs.append(checker.workdir)
            checker.proc = SimpleNamespace(poll=lambda: 0 if len(workdirs) == 3 else None)
            return True

        with patch.object(MihomoChecker, "start", start), patch.object(MihomoChecker, "stop") as stop, \
                patch.object(MihomoChecker, "_probe_once", side_effect=[None] * 3 + [220, 100, 130] + [None] * 12), \
                patch.object(MihomoChecker, "confirm_http_success", return_value={"JP"}), \
                patch("app.purity.STOPPING.wait", return_value=False):
            result = retest_node(self.cfg, node)
            self.assertEqual(result["delay_ms"], 130)
            self.assertEqual([t["successes"] for t in result["targets"]], [0, 3])
            failed = retest_node(self.cfg, node)
            self.assertFalse(failed["connected"])
            self.assertIsNone(failed["delay_ms"])
            with self.assertRaises(RuntimeError):
                retest_node(self.cfg, node)
            self.assertEqual(stop.call_count, 3)
        self.assertFalse(self.cfg.connectivity_enabled)
        self.assertFalse(any(path.exists() for path in workdirs))

    def test_protocol_requires_admin_and_exact_config(self):
        rec = DecisionRecorder(self.cfg, kind="full", mode="shadow")
        node = {"name": "JP", "type": "vless", "server": "jp.example.com", "port": 443, "uuid": SECRET_UUID}
        rec.register_proxy(node, source_id="sub-alpha")
        targets = [{"host": "test.example", "successes": 0, "attempts": 3, "required": 2,
                    "failures": {"未获得有效延迟": 3}}]
        rec.record_probe(node, {"connectivity_targets": targets})
        rec.record_rejection(node, "connectivity", "连通性失败")
        self.assertTrue(rec.flush({"total_in": 1}, ok=True, publish_version=None))
        detail = get_node_detail(telemetry_path(self.cfg.path), config_id(node))
        self.assertEqual(detail["probe"]["targets"], targets)
        snapshot = self.root / "node-review" / "latest.json"
        snapshot.parent.mkdir(exist_ok=True)
        other = dict(node, uuid="different")
        snapshot.write_text(json.dumps({"rows": [{"proxy": other}, {"proxy": node}]}))
        url = f"/api/nodes/{config_id(node)}/protocol?run_id={rec.run_id}"
        with TestClient(web.app, headers={"X-Requested-With": "XMLHttpRequest"}) as client, \
                patch.object(web, "CFG", self.cfg), patch.object(web, "_admin_password", "pw123"):
            self.assertEqual(client.post(url).status_code, 401)
            client.auth = (web.ADMIN_USER, "pw123")
            response = client.post(url)
            self.assertEqual(response.json()["uuid"], SECRET_UUID)
            self.assertEqual(response.json()["name"], "JP")
            link = client.post(url + "&format=link").json()["link"]
            self.assertTrue(link.startswith(f"vless://{SECRET_UUID}@jp.example.com:443?"))
            self.assertTrue(link.endswith("#JP"))
            snapshot.write_text(json.dumps({"rows": [{"proxy": dict(node, **{"dialer-proxy": "front"})}]}))
            self.assertEqual(client.post(url).json()["dialer-proxy"], "front")
            self.assertEqual(client.post(url + "&format=link").status_code, 422)
            self.assertEqual(response.headers["cache-control"], "no-store")
            snapshot.write_text(json.dumps({"rows": [{"proxy": other}]}))
            self.assertEqual(client.post(url).status_code, 404)

    def test_schema_excludes_unreturned_fields_and_preserves_null_booleans(self):
        rec = DecisionRecorder(self.cfg, kind="full", mode="shadow")
        p_true = {"name": "🇺🇸 TrueRes", "type": "vless", "server": "a.example.com", "port": 443, "uuid": SECRET_UUID}
        p_false = {"name": "🇯🇵 FalseRes", "type": "ss", "server": "b.example.com", "port": 443, "password": SECRET_PW}
        p_null = {"name": "🇸🇬 NullRes", "type": "wireguard", "server": "c.example.com", "port": 51820, "private-key": SECRET_PRIVKEY}
        rec.register_proxy(p_true, source_id="sub-alpha")
        rec.register_proxy(p_false, source_id="sub-alpha")
        rec.register_proxy(p_null, source_id="sub-mcii", source_type="mcii", source_origin="upstream_mcii", upstream_exit_ip="203.0.113.5")

        r_true = {"connected": True, "exit_ip": "198.51.100.1", "fixed_exit": True, "country": "US", "score": 5, "score_source": "current", "attr_status": "valid", "is_residential": True, "is_broadcast": False, "asn": 12345, "as_organization": "ResISP", "connectivity_attempts": 3, "connectivity_successes": 3, "delay_ms": 42, "exit_elapsed_ms": 110.5}
        r_false = {"connected": True, "exit_ip": "198.51.100.2", "fixed_exit": True, "country": "JP", "score": 20, "score_source": "current", "attr_status": "valid", "is_residential": False, "is_broadcast": True, "asn": 54321, "as_organization": "DcISP"}
        r_null = {"connected": True, "exit_ip": "2606:4700::9", "fixed_exit": True, "country": "SG", "score": None, "score_source": "none", "attr_status": "partial", "is_residential": None, "is_broadcast": None, "asn": 13335, "as_organization": "Cloudflare"}

        for p, r, groups in ((p_true, r_true, ["🎯 纯净优选"]), (p_false, r_false, []), (p_null, r_null, [])):
            rec.record_probe(p, r)
            rec.record_winner(p, r, assigned_groups=groups, tie_meta={"exit_group_key": f"{p['type']}|{r['exit_ip']}", "standby_rank": 0, "tie_break_basis": "sole_candidate"})

        self.assertTrue(rec.flush({"total_in": 3, "country_kept": 3, "country_excluded": 0, "proxies_out": 3}, ok=True, publish_version="abc123"))

        db_path = telemetry_path(self.cfg.path)
        conn = sqlite3.connect(str(db_path))
        try:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(publish_decisions)").fetchall()}
            for forbidden in ("mobile", "business", "hosting", "native", "dual_isp"):
                self.assertNotIn(forbidden, cols)
            row_null = conn.execute("SELECT is_residential, is_broadcast FROM publish_decisions WHERE config_id = ?", (config_id(p_null),)).fetchone()
            self.assertEqual(row_null, (None, None))
        finally:
            conn.close()

        # API checks: auth, CSRF, filters (especially unknown=NULL vs false), detail, finish-preview
        client = TestClient(web.app)
        self.addCleanup(client.close)
        with patch.object(web, "CFG", self.cfg), patch.object(web, "STATE", self.state), patch.object(web, "_admin_password", "pw123"):
            # Unauthenticated -> 401
            self.assertEqual(client.get("/api/runs").status_code, 401)
            self.assertEqual(client.get("/api/runs/latest/funnel").status_code, 401)
            self.assertEqual(client.get("/api/nodes").status_code, 401)
            self.assertEqual(client.get(f"/api/nodes/{config_id(p_true)}").status_code, 401)
            self.assertEqual(client.post("/api/run/finish-preview", headers={"X-Requested-With": "XMLHttpRequest"}).status_code, 401)

            client.auth = (web.ADMIN_USER, "pw123")
            # Missing X-Requested-With on POST -> 403
            self.assertEqual(client.post("/api/run/finish-preview").status_code, 403)

            # Runs & funnel
            runs_resp = client.get("/api/runs?limit=10")
            self.assertEqual(runs_resp.status_code, 200)
            runs_data = runs_resp.json()
            self.assertEqual(len(runs_data["items"]), 1)
            self.assertEqual(runs_data["items"][0]["run_id"], rec.run_id)

            funnel_resp = client.get("/api/runs/latest/funnel")
            self.assertEqual(funnel_resp.status_code, 200)
            self.assertEqual(funnel_resp.json()["run_id"], rec.run_id)
            self.assertGreaterEqual(len(funnel_resp.json()["stages"]), 1)
            self.assertEqual(client.get("/api/runs/missing-id/funnel").status_code, 404)

            # Boolean filters: true / false / unknown (NULL) MUST NOT conflate unknown with false
            r_u = client.get("/api/nodes?is_residential=unknown").json()
            r_f = client.get("/api/nodes?is_residential=false").json()
            r_t = client.get("/api/nodes?is_residential=true").json()
            self.assertEqual([i["display_name"] for i in r_u["items"]], ["🇸🇬 NullRes"])
            self.assertEqual([i["display_name"] for i in r_f["items"]], ["🇯🇵 FalseRes"])
            self.assertEqual([i["display_name"] for i in r_t["items"]], ["🇺🇸 TrueRes"])
            self.assertIsNone(r_u["items"][0]["is_residential"])
            self.assertTrue(r_u["items"][0]["has_mcii_source"])

            b_u = client.get("/api/nodes?is_broadcast=unknown").json()
            self.assertEqual([i["display_name"] for i in b_u["items"]], ["🇸🇬 NullRes"])

            # Unscored only filter
            unscored = client.get("/api/nodes?unscored_only=true").json()
            self.assertEqual(unscored["total"], 1)
            self.assertEqual(unscored["items"][0]["display_name"], "🇸🇬 NullRes")

            # Score range & country filter
            clean = client.get("/api/nodes?score_max=15&country=US").json()
            self.assertEqual(clean["total"], 1)
            self.assertEqual(clean["items"][0]["config_id"], config_id(p_true))

            # Single node detail
            detail_resp = client.get(f"/api/nodes/{config_id(p_true)}?run_id=latest")
            self.assertEqual(detail_resp.status_code, 200)
            detail = detail_resp.json()
            self.assertTrue(detail["purity"]["in_low_purity_group"])
            self.assertEqual(detail["purity"]["fraud_score"], 5)
            self.assertEqual(detail["exit"]["exit_ip"], "198.51.100.1")
            self.assertEqual(detail["attributes"]["is_residential"], True)
            self.assertEqual(detail["attributes"]["is_broadcast"], False)
            self.assertEqual(len(detail["exit"]["observations"]), 1)
            self.assertEqual(len(detail["sources"]), 1)
            self.assertIn("front_config_id", detail["probe"])
            self.assertEqual(detail["group_peers"][0]["attempts"], 3)
            self.assertEqual(detail["group_peers"][0]["successes"], 3)
            self.assertEqual(detail["group_peers"][0]["delay_ms"], 42)
            self.assertEqual(detail["group_peers"][0]["exit_elapsed_ms"], 110.5)
            facets_by_role = client.get("/api/nodes").json()["facets"]["by_role"]
            self.assertEqual(
                set(facets_by_role.keys()),
                {"all", "winner", "standby", "rejected", "ip_mismatch", "attr_incomplete"},
            )
            self.assertEqual(facets_by_role["all"], 3)
            self.assertEqual(facets_by_role["winner"], 3)
            self.assertEqual(facets_by_role["attr_incomplete"], 1)
            self.assertEqual(client.get("/api/nodes/nonexistent?run_id=latest").status_code, 404)

            # finish-preview while idle and while running
            fp_idle = client.post("/api/run/finish-preview", headers={"X-Requested-With": "XMLHttpRequest"})
            self.assertEqual(fp_idle.status_code, 200)
            self.assertFalse(fp_idle.json()["running"])

            self.state.running = True
            self.state.progress = RunProgress()
            self.state.progress.update(total_nodes=10, nodes=1)
            self.out_path.parent.mkdir(parents=True, exist_ok=True)
            self.out_path.write_text(yaml.safe_dump({"proxies": [{"name": f"n{i}"} for i in range(30)]}), encoding="utf-8")
            fp_run = client.post("/api/run/finish-preview", headers={"X-Requested-With": "XMLHttpRequest"})
            self.assertEqual(fp_run.status_code, 200)
            fp_json = fp_run.json()
            self.assertTrue(fp_json["running"])
            self.assertEqual(fp_json["completed_nodes"], 1)
            self.assertEqual(fp_json["total_nodes"], 10)
            self.assertEqual(fp_json["skipped_nodes"], 9)
            self.assertEqual(fp_json["previous_published_proxies"], 30)
            self.assertTrue(fp_json["guard_risk"])

            # ZERO secret leakage across DB dump and all API responses
            dump = self._dump_sqlite_text(db_path)
            api_blobs = [
                json.dumps(runs_data),
                json.dumps(funnel_resp.json()),
                json.dumps(client.get("/api/nodes").json()),
                json.dumps(detail),
                json.dumps(client.get(f"/api/nodes/{config_id(p_false)}").json()),
                json.dumps(client.get(f"/api/nodes/{config_id(p_null)}").json()),
                json.dumps(fp_json),
            ]
            combined = dump + "\n" + "\n".join(api_blobs)
            for secret in (SECRET_PW, SECRET_UUID, SECRET_PRIVKEY, SECRET_SUB_TOKEN, SECRET_HOOK):
                self.assertNotIn(secret, combined)

    def test_retention_pruning_keeps_configured_runs(self):
        for idx in range(8):
            rec = DecisionRecorder(self.cfg, kind="full", run_id=f"20261220-12000{idx}-aaa{idx:03d}")
            p = {"name": f"🇺🇸 Node{idx}", "type": "vless", "server": f"n{idx}.example.com", "port": 443, "uuid": f"u-{idx}"}
            rec.register_proxy(p, source_id="sub-alpha")
            rec.record_winner(p, {"exit_ip": f"198.51.100.{idx + 1}", "fixed_exit": True, "score": 10})
            self.assertTrue(rec.flush({"total_in": 1, "proxies_out": 1}, ok=True))

        db_path = telemetry_path(self.cfg.path)
        conn = sqlite3.connect(str(db_path))
        try:
            run_count = conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
            self.assertEqual(run_count, 5)
            ident_count = conn.execute("SELECT COUNT(*) FROM config_identities").fetchone()[0]
            self.assertEqual(ident_count, 5)
        finally:
            conn.close()

    async def test_download_uses_matching_history_and_reports_ua_without_urls(self):
        self.cfg.data.update(fetch_direct_fallback=False, min_nodes_per_subscription=5)
        small = self.cfg.subscriptions[0]
        for sid in ("explicit", "zero", "changed", "large", "new"):
            self.cfg.subscriptions.append({"id": sid, "url": f"https://{sid}.invalid/{SECRET_SUB_TOKEN}"})
        _, explicit, zero, changed, large, new = self.cfg.subscriptions
        explicit["min_nodes"] = 3
        zero["min_nodes"] = 0
        for source in (small, explicit, zero, changed):
            self.state.record_count(source, 3)
        self.state.record_count(large, 20)
        changed["url"] += "/new"
        counts = {small["url"]: 2, explicit["url"]: 2, zero["url"]: 1,
                  changed["url"]: 4, large["url"]: 5, new["url"]: 4}
        offline = False

        async def read_body(client, url, *, headers, **kwargs):
            count = counts[url]
            if url == small["url"]:
                if offline:
                    raise fetcher.FetchError("fetch", "offline", kind="transient")
                if headers["User-Agent"] == fetcher.PRIMARY_SUBSCRIPTION_UA:
                    count = 1
            nodes = [dict(name=f"US {i}", type="socks5", server="node.example.com", port=1000 + i)
                     for i in range(count)]
            return {}, yaml.safe_dump({"proxies": nodes}).encode()

        with (patch("app.fetcher.read_body", side_effect=read_body),
              patch("app.pipeline.fetch_text_cached", side_effect=fetcher.FetchError("fetch-ini", "stop"))):
            report = await run_pipeline(self.cfg, self.state, manual=True)
            self.assertEqual(report["failed_step"], "fetch-ini")
            self.assertEqual([s["id"] for s in report["sources_failed"]], ["explicit", "changed", "new"])
            routes = report["source_routes"]
            self.assertEqual([r["id"] for r in routes if r["ua_fallback"]], [small["id"]])
            self.assertNotIn(SECRET_SUB_TOKEN, json.dumps(routes))
            self.assertEqual(self.state.source_count(small), 2)
            self.assertEqual(self.state.source_count(zero), 1)
            self.assertEqual(self.state.source_count(large), 5)
            self.assertIsNone(self.state.source_count(changed))

            offline = True
            self.cfg.data["subscriptions"] = [small]
            self.state.record_count(small, 3)
            self.state.source_counts[small["id"]]["time"] = "2026-01-01 00:00:00"
            before = copy.deepcopy(self.state.source_counts)
            report = await run_pipeline(self.cfg, self.state, manual=True)
            self.assertEqual(report["source_routes"], [
                {"id": small["id"], "route": "cache-fallback", "ua_fallback": False}])
            self.assertEqual(report["sources_cache_fallback"], [small["id"]])
            self.assertEqual(self.state.source_counts, before)

    async def test_corrupted_telemetry_db_does_not_block_publish(self):
        # Write garbage bytes into telemetry.sqlite3
        db_path = telemetry_path(self.cfg.path)
        db_path.write_bytes(b"THIS IS NOT A VALID SQLITE DATABASE" * 50)

        nodes = [
            {"name": "🇺🇸 US Secret", "type": "vless", "server": "edge.example.com", "port": 443, "uuid": SECRET_UUID},
            {"name": "🇯🇵 JP Secret", "type": "ss", "server": "jp.example.com", "port": 443, "password": SECRET_PW},
        ]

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
                for i, p in enumerate(proxies):
                    ip = f"1.1.1.{90 + i}"
                    out[dedup_key(p)] = {
                        "connected": True,
                        "exit_ip": ip,
                        "exit_samples": [[ip, ip, ip], [ip, ip, ip]],
                        "exit_site_stats": {SITES[0]: {"有效": 2}, SITES[1]: {"有效": 2}},
                        "exit_ip_sites": {ip: [SITES[0], SITES[1]]},
                        "connectivity_attempts": 3,
                        "connectivity_successes": 3,
                        "connectivity_samples_ms": [30, 35, 40],
                        "delay_ms": 35,
                        "country": "US" if i == 0 else "JP",
                        "measured": True,
                        "score": 8,
                        "score_source": "current",
                        "match": True,
                    }
                if self.exit_history is not None:
                    self.exit_history.verify(proxies, out)
                return out

        fake_validate = SimpleNamespace(returncode=0, stdout="", stderr="")
        with patch("app.pipeline.fetch_subscription", new=AsyncMock(return_value=nodes)), \
             patch("app.pipeline.fetch_text_cached", new=AsyncMock(return_value=(MINIMAL_INI, False))), \
             patch("app.pipeline.MihomoChecker", new=FakeChecker), \
             patch("app.pipeline.run_process", return_value=fake_validate):
            report = await run_pipeline(self.cfg, self.state, manual=True)

        self.assertTrue(report["ok"], report)
        self.assertTrue(self.out_path.exists())
        published = yaml.safe_load(self.out_path.read_text(encoding="utf-8"))
        self.assertEqual(len(published["proxies"]), 2)

    async def test_mcii_source_meta_and_post_verify_site_observations(self):
        mcii_url = "https://proxy.mcii.cc/sub?token=MCII_SUB_FIXTURE"
        manual_url = "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443#manual"
        self.cfg.data["subscriptions"] = [
            {"id": "sub-mcii", "name": "MCII", "url": mcii_url, "enabled": True},
            {"id": "sub-nodes", "name": "Manual", "url": manual_url, "enabled": True},
        ]
        p_mcii = {"name": "🇺🇸 US MCII", "type": "vless", "server": "mcii.example.com", "port": 443, "uuid": SECRET_UUID}
        p_node = {"name": "🇯🇵 JP Manual", "type": "ss", "server": "jp.example.com", "port": 443, "password": SECRET_PW}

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
                for i, p in enumerate(proxies):
                    ip = "1.1.1.50" if i == 0 else "8.8.8.60"
                    channel = SimpleNamespace(
                        exit_policy="subnet",
                        _select=lambda _n: None,
                        _score_session=lambda *a, **kw: _FakeSession(ip),
                    )
                    with patch("app.fixed_exit.local_ipv4", return_value="4.2.2.250"):
                        samples = sample_exit(channel, p)
                    out[dedup_key(p)] = {
                        "connected": True,
                        "exit_ip": ip,
                        "exit_samples": samples,
                        "exit_site_stats": channel.exit_site_stats,
                        "exit_ip_sites": channel.exit_ip_sites,
                        "exit_round_observations": channel.exit_round_observations,
                        "connectivity_attempts": 3,
                        "connectivity_successes": 3,
                        "connectivity_samples_ms": [25, 30, 35],
                        "delay_ms": 30,
                        "country": "US" if i == 0 else "JP",
                        "measured": True,
                        "score": 10,
                        "score_source": "current",
                        "match": True,
                    }
                if self.exit_history is not None:
                    self.exit_history.verify(proxies, out)
                return out

        class _FakeSession:
            def __init__(self, ip):
                self._ip = ip

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def get(self, url):
                if url == SITES[2]:
                    raise TimeoutError()
                return SimpleNamespace(status_code=200, text=self._ip)

        async def fake_fetch(url, _client, *, sub_id, min_nodes_override, allow_cache_fallback):
            return [copy.deepcopy(p_mcii)] if url == mcii_url else [copy.deepcopy(p_node)]

        fake_validate = SimpleNamespace(returncode=0, stdout="", stderr="")
        with patch("app.pipeline.fetch_subscription", new=fake_fetch), \
             patch("app.pipeline.fetch_text_cached", new=AsyncMock(return_value=(MINIMAL_INI, False))), \
             patch("app.pipeline.MihomoChecker", new=FakeChecker), \
             patch("app.pipeline.run_process", return_value=fake_validate):
            report = await run_pipeline(self.cfg, self.state, manual=True)
        self.assertTrue(report["ok"], report)

        db_path = telemetry_path(self.cfg.path)
        listing = query_nodes(db_path)
        by_cid = {item["config_id"]: item for item in listing["items"]}
        self.assertTrue(by_cid[config_id(p_mcii)]["has_mcii_source"])
        self.assertFalse(by_cid[config_id(p_node)]["has_mcii_source"])

        mcii_detail = get_node_detail(db_path, config_id(p_mcii))
        self.assertEqual(mcii_detail["sources"][0]["source_type"], "mcii")
        self.assertEqual(mcii_detail["sources"][0]["source_origin"], "upstream_mcii")
        obs = mcii_detail["exit"]["observations"]
        self.assertTrue(any(o["site_url"] == SITES[0] and o["round_no"] == 1 and o["status"] == "ok" for o in obs))
        self.assertTrue(any(o["site_url"] == SITES[0] and o["round_no"] == 2 and o["status"] == "ok" for o in obs))
        self.assertTrue(any(o["site_url"] == SITES[2] and o["status"] == "timeout" for o in obs))
        self.assertFalse(any(o["site_url"] == "exit-verify" for o in obs))

        node_detail = get_node_detail(db_path, config_id(p_node))
        self.assertEqual(node_detail["sources"][0]["source_type"], "nodes")
        self.assertEqual(node_detail["sources"][0]["source_origin"], "local_measured")

    async def test_wave1_p1_regressions_downstream_rejection_funnel_and_metrics(self):
        # P1 #1: duplicate node in 2 subs whose kept copy fails connectivity MUST record 'connectivity', not 'dedup'.
        self.cfg.data["subscriptions"] = [
            {"id": "sub-1", "name": "S1", "url": "https://s1.example.invalid/a", "enabled": True},
            {"id": "sub-2", "name": "S2", "url": "https://s2.example.invalid/b", "enabled": True},
        ]
        dup_node = {"name": "🇺🇸 US DupFail", "type": "vless", "server": "dup.example.com", "port": 443, "uuid": SECRET_UUID}
        ok_node = {"name": "🇯🇵 JP Ok", "type": "ss", "server": "ok.example.com", "port": 443, "password": SECRET_PW}

        class FakeChecker:
            def __init__(self, cfg):
                self.cfg = cfg
                self.summary = {
                    "unique_exit_ips": 1,
                    "ippure_requests_total": 1,
                    "cache_hits": 0,
                    "coalesced_count": 2,
                    "rate_limited_count": 0,
                }
                self.exit_history = None
                self.purity_cooldown = None
                self.progress = None
                self.finish_requested = None
                self.custom_front_key = None

            def cancel(self):
                pass

            def check_all(self, proxies):
                out = {}
                for p in proxies:
                    if p["server"] == "dup.example.com":
                        out[dedup_key(p)] = {
                            "connected": False,
                            "connectivity_attempts": 3,
                            "connectivity_successes": 0,
                            "connectivity_error": "timeout",
                        }
                    else:
                        out[dedup_key(p)] = {
                            "connected": True,
                            "exit_ip": "1.1.1.77",
                            "exit_samples": [["1.1.1.77", "1.1.1.77", "1.1.1.77"], ["1.1.1.77", "1.1.1.77", "1.1.1.77"]],
                            "exit_site_stats": {SITES[0]: {"有效": 2}, SITES[1]: {"有效": 2}},
                            "exit_ip_sites": {"1.1.1.77": [SITES[0], SITES[1]]},
                            "connectivity_attempts": 3,
                            "connectivity_successes": 3,
                            "connectivity_samples_ms": [20, 22, 24],
                            "delay_ms": 22,
                            "country": "JP",
                            "measured": True,
                            "score": 8,
                            "score_source": "current",
                            "match": True,
                        }
                if self.exit_history is not None:
                    self.exit_history.verify(proxies, out)
                return out

        async def fake_fetch(url, _client, *, sub_id, min_nodes_override, allow_cache_fallback):
            if "s1." in url:
                return [copy.deepcopy(dup_node), copy.deepcopy(ok_node)]
            return [copy.deepcopy(dup_node)]

        fake_validate = SimpleNamespace(returncode=0, stdout="", stderr="")
        with patch("app.pipeline.fetch_subscription", new=fake_fetch), \
             patch("app.pipeline.fetch_text_cached", new=AsyncMock(return_value=(MINIMAL_INI, False))), \
             patch("app.pipeline.MihomoChecker", new=FakeChecker), \
             patch("app.pipeline.run_process", return_value=fake_validate):
            report = await run_pipeline(self.cfg, self.state, manual=True)
        self.assertTrue(report["ok"], report)

        db_path = telemetry_path(self.cfg.path)
        detail = get_node_detail(db_path, config_id(dup_node))
        self.assertEqual(detail["node"]["reject_stage"], "connectivity")

        # P1 #2 & P1 #3: funnel connectivity/fixed_exit counts + canonical metrics keys
        client = TestClient(web.app)
        self.addCleanup(client.close)
        client.auth = (web.ADMIN_USER, "pw")
        with patch.object(web, "CFG", self.cfg), patch.object(web, "STATE", self.state), patch.object(web, "_admin_password", "pw"):
            runs = client.get("/api/runs?limit=5").json()["items"]
            m = runs[0]["metrics"]
            self.assertEqual(m["unique_exit_ips"], 1)
            self.assertEqual(m["ippure_requests_total"], 1)
            self.assertEqual(m["cache_hits"], 0)
            self.assertEqual(m["coalesced_count"], 2)
            self.assertEqual(m["rate_limited_count"], 0)

            stages = {s["stage"]: s for s in client.get("/api/runs/latest/funnel").json()["stages"]}
            self.assertEqual(stages["connectivity"]["input"], 2)
            self.assertEqual(stages["connectivity"]["kept"], 1)
            self.assertEqual(stages["connectivity"]["rejected"], 1)
            self.assertEqual(stages["fixed_exit"]["input"], 1)
            self.assertEqual(stages["fixed_exit"]["kept"], 1)


if __name__ == "__main__":
    unittest.main()
