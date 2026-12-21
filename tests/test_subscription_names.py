"""Subscription display names must persist without running the pipeline."""
import copy
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.config import Config, DEFAULTS
from app.pipeline import ServiceState
from app import web


class SubscriptionNameTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        data = copy.deepcopy(DEFAULTS)
        data["subscriptions"] = [
            {"id": "legacy", "url": "https://legacy.example.invalid/sub",
             "enabled": True}]
        self.cfg = Config(data=data, path=Path(temp.name) / "config.json")
        self.state = ServiceState(next_run="2030-01-01 12:00:00")
        for key, value in {"CFG": self.cfg, "STATE": self.state,
                           "_admin_password": "preview"}.items():
            p = patch.object(web, key, value)
            p.start()
            self.addCleanup(p.stop)
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.start = stack.enter_context(patch.object(web, "_start_run", return_value=True))
        self.reschedule = stack.enter_context(patch.object(web, "reschedule"))
        self.client = TestClient(web.app)
        self.addCleanup(self.client.close)
        self.client.auth = (web.ADMIN_USER, "preview")
        self.client.headers["X-Requested-With"] = "XMLHttpRequest"
        self.assertEqual(self.client.get('/api/config').status_code, 200)

    def test_create_optional_name_and_keep_legacy_subscription(self):
        for index, extra in enumerate(({}, {"name": "  主用机场  "})):
            response = self.client.post("/api/subscriptions", json={
                "url": f"https://example.invalid/sub/{index}", **extra})
            self.assertEqual(response.status_code, 200)
            self.assertFalse(response.json()["run_started"])
            self.assertTrue(response.json()["saved_only"])
        self.start.assert_not_called()
        self.reschedule.assert_not_called()
        stored = Config.load(self.cfg.path).subscriptions
        self.assertNotIn("name", stored[0])
        self.assertEqual([s["name"] for s in stored[1:]], ["", "主用机场"])
        self.assertEqual(self.client.get("/api/config").json()["subscriptions"], stored)

    def test_add_share_links_and_save_stability_settings_without_run(self):
        response = self.client.post('/api/subscriptions', json={'url': 'vless://fixture@192.0.2.1:443?security=none#sample'})
        self.assertEqual(response.status_code, 200)
        self.start.reset_mock()
        self.cfg.data['notify_enabled'] = False
        response = self.client.put('/api/config', json={'run_now':False, 'connectivity_rounds':5, 'excluded_protocols':['vless','vmess']})
        self.assertEqual(response.status_code, 200, response.text)
        self.start.assert_not_called()
        stored = Config.load(self.cfg.path)
        self.assertEqual(stored.data['connectivity_rounds'], 5)
        self.assertEqual(stored.data['excluded_protocols'], ['vless','vmess'])
        response = self.client.patch('/api/subscriptions/legacy', json={'url':'vmess://invalid-secret'})
        self.assertEqual(response.status_code, 400)
        self.assertNotIn('invalid-secret', response.text)

    def test_summary_does_not_serialize_large_node_lists(self):
        self.state.last_run = {'ok':True, 'proxies_out':12, 'connectivity_samples':[{'name':'large'}]*5000,
            'step_timings':{'connectivity':35.1}, 'check_timings':{'chain':8.4, 'cf':2.6},
            'prefilter_excluded_names':['large']*5000, 'tested_chains':[{'node':'a','front':'b'}]*10,
            'sources_failed':[{'url':'private-link', 'id':'fixture', 'error':'timeout'}]}
        response = self.client.get('/api/status?summary=true')
        self.assertEqual(response.status_code, 200)
        self.assertLess(len(response.content), 2000)
        last = response.json()['last_run']
        self.assertNotIn('connectivity_samples',last)
        self.assertNotIn('prefilter_excluded_names',last)
        self.assertEqual(last['step_timings'], {'connectivity':35.1})
        self.assertEqual(last['check_timings'], {'chain':8.4, 'cf':2.6})
        self.assertEqual(last['tested_chains_count'],10)
        self.assertNotIn('private-link',response.text)

    def test_purity_errors_summary_and_detail_require_matching_round_and_admin(self):
        self.state.last_run = {"started_at": "08:00", "purity_errors": [
            {"name": f"node-{index}", "reason": "评分接口 · HTTP 503",
             "failures": [{"response": "private-body", "reason": "评分接口 · HTTP 503"}] * 2} for index in range(21)
        ] + [{"name": "legacy", "reason": "ConnectError"}]}
        self.state.last_run["purity_errors"][0]["failures"][0] = {"reason": "代理节点 · ProxyError"}
        response = self.client.get("/api/status?summary=true")
        self.assertNotIn("private-body", response.text)
        self.assertEqual(response.json()["last_run"]["purity_error_nodes"], 22)
        self.assertEqual(response.json()["last_run"]["purity_error_groups"], [
            {"reason": "评分接口 · HTTP 503", "count": 21}, {"reason": "代理节点 · ProxyError", "count": 1},
            {"reason": "ConnectError", "count": 1}])
        endpoint = "/api/purity-errors"
        params = {"started_at": "08:00", "reason": "评分接口 · HTTP 503"}
        self.assertEqual(self.client.get(endpoint, params=params, auth=None).status_code, 401)
        self.assertEqual(len(self.client.get(endpoint, params=params).json()["items"]), 20)
        second = self.client.get(endpoint, params={**params, "page": 2})
        self.assertEqual(second.json()["items"], [self.state.last_run["purity_errors"][20]])
        self.assertIn("no-store", second.headers["cache-control"])
        self.assertEqual(self.client.get(endpoint, params={**params, "page": 0}).status_code, 400)
        self.state.last_run = {"started_at": "09:00"}
        self.assertEqual(self.client.get(endpoint, params=params).status_code, 409)

    def test_risk_diagnostics_are_scoped_by_metric(self):
        self.state.last_run = {"started_at": "10:00", "purity_errors": [{"name": "first", "reason": "timeout"}]}
        report = self.client.get("/api/status?summary=true").json()["last_run"]
        self.assertEqual(report["purity_error_groups"], [{"reason": "timeout", "count": 1}])
        self.assertNotIn("cf_error_groups", report)
        self.assertNotIn("ig_error_groups", report)
        params = {"started_at": "10:00", "reason": "timeout", "metric": "purity"}
        self.assertEqual(self.client.get("/api/purity-errors", params=params, auth=None).status_code, 401)
        self.assertEqual(self.client.get("/api/purity-errors", params=params).json()["items"][0]["name"], "first")
        params["metric"] = "other"
        self.assertEqual(self.client.get("/api/purity-errors", params=params).status_code, 400)

    def test_country_settings_and_round_snapshot(self):
        self.cfg.data["notify_enabled"] = False
        config = self.client.get("/api/config?summary=true").json()
        self.assertEqual(config["included_countries"], [])
        self.assertEqual([config["available_countries"][code] for code in ("US", "KR", "JP", "SG", "HK", "TW")],
                         ["美国", "韩国", "日本", "新加坡", "香港", "台湾"])
        response = self.client.put("/api/config", json={"run_now": False, "included_countries": [" us ", "JP", "US"]})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(Config.load(self.cfg.path).included_countries, ["US", "JP"])
        for invalid in ("US", ["ZZ"], [""], [123], ["US"] * 100):
            response = self.client.put("/api/config", json={"included_countries": invalid})
            self.assertEqual(response.status_code, 400, response.text)
            self.assertEqual(self.cfg.included_countries, ["US", "JP"])
        self.state.last_run = {"included_countries": ["US", "JP"], "country_kept": 0, "protocol_kept": 0,
                               "connectivity_batch_size": 50, "connectivity_direct_successes": [0, 10, 25]}
        response = self.client.put("/api/config", json={"run_now": False, "included_countries": []})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(Config.load(self.cfg.path).included_countries, [])
        last = self.client.get("/api/status?summary=true").json()["last_run"]
        self.assertEqual(last["included_countries"], ["US", "JP"])
        self.assertEqual(last["country_kept"], 0)
        self.assertEqual(last["protocol_kept"], 0)
        self.assertEqual(last["connectivity_batch_size"], 50)
        self.assertEqual(last["connectivity_direct_successes"], [0, 10, 25])
        self.start.assert_not_called()

    def test_rename_and_clear_without_changing_schedule_or_inputs(self):
        original = self.cfg.subscriptions[0].copy()
        for value in ("  <img src=x onerror=alert(1)>机场  ", " " * 3):
            response = self.client.patch("/api/subscriptions/legacy", json={"name": value})
            self.assertEqual(response.status_code, 200)
            self.assertFalse(response.json()["run_started"])
            self.assertEqual(response.json()["next_run"], self.state.next_run)
            stored = Config.load(self.cfg.path).subscriptions[0]
            self.assertRegex(stored.pop("updated_at"), r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
            self.assertEqual(stored, {**original, "name": value.strip()})
        self.start.assert_not_called()
        self.reschedule.assert_not_called()

    def test_name_length_validation_is_atomic(self):
        response = self.client.patch("/api/subscriptions/legacy", json={"name": "名" * 100})
        self.assertEqual(response.status_code, 200)
        before = self.cfg.path.read_bytes()
        for body in ({"name": "名" * 101, "enabled": False}, {"name": 123}):
            response = self.client.patch("/api/subscriptions/legacy", json=body)
            self.assertEqual(response.status_code, 400)
            self.assertTrue(response.json()["errors"])
            self.assertEqual(self.cfg.path.read_bytes(), before)
        response = self.client.post("/api/subscriptions", json={
            "url": "https://example.invalid/new", "name": "x" * 101})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(len(self.cfg.subscriptions), 1)

    def test_toggle_and_mixed_patch_still_trigger_pipeline(self):
        self.cfg.data["execution_start"] = "00:00"
        self.client.patch("/api/subscriptions/legacy", json={"name": "备用"})
        for body in ({"enabled": False}, {"enabled": True, "name": "主用"}):
            response = self.client.patch("/api/subscriptions/legacy", json=body)
            self.assertEqual(response.status_code, 200)
            self.assertTrue(response.json()["run_started"])
        self.assertEqual(self.start.call_count, 2)
        self.assertEqual(self.reschedule.call_count, 2)
        self.assertEqual(Config.load(self.cfg.path).subscriptions[0]["name"], "主用")

    def test_missing_subscription_and_csrf(self):
        response = self.client.patch("/api/subscriptions/missing", json={"name": "不存在"})
        self.assertEqual(response.status_code, 404)
        del self.client.headers["X-Requested-With"]
        response = self.client.patch("/api/subscriptions/legacy", json={"name": "拒绝"})
        self.assertEqual(response.status_code, 403)
        self.assertNotIn("name", self.cfg.subscriptions[0])
        self.start.assert_not_called()


if __name__ == "__main__":
    unittest.main()
