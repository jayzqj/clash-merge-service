"""connectivity_skip_keywords: matched nodes skip connectivity and are only scored."""
import copy
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import AsyncMock, patch

import yaml
from fastapi.testclient import TestClient

from app import pipeline, web
from app.config import Config, DEFAULTS
from app.merge import dedup_key

INI = "\n".join([
    "[custom]",
    "ruleset=🚀 手动选择,[]FINAL",
    "custom_proxy_group=🚀 手动选择`select`.*",
    "",
])


def node(name, index):
    return {"name": name, "type": "ss", "server": f"node{index}.invalid",
            "port": 443, "cipher": "aes-128-gcm", "password": "test-secret"}


class ConfigFixture:
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "output").mkdir()
        data = copy.deepcopy(DEFAULTS)
        data.update(notify_enabled=False, output_path=str(self.root / "output" / "out.yaml"),
                    execution_start="00:00", execution_end="23:59",
                    subscriptions=[{"id": "test", "url": "https://example.invalid/sub"}])
        self.cfg = Config(data=data, path=self.root / "config.json")


class PipelineSkipTests(ConfigFixture, unittest.IsolatedAsyncioTestCase):
    async def test_skipped_node_is_published_and_reported(self):
        ps = [node("日本 01", 1), node("美国 RackNerd 01", 2), node("日本 02", 3)]
        records = {
            dedup_key(ps[0]): {"connected": True, "measured": True, "score": 5, "attempts": 1},
            dedup_key(ps[1]): {"connected": True, "connectivity_skipped": True,
                               "measured": True, "score": 10, "attempts": 1},
            dedup_key(ps[2]): {"connected": False, "measured": False, "score": None, "attempts": 0},
        }

        async def write(cfg, doc):
            Path(cfg.output_path).write_text(yaml.safe_dump(doc, allow_unicode=True), encoding="utf-8")

        with patch.object(pipeline, "fetch_subscription", AsyncMock(return_value=copy.deepcopy(ps))), \
             patch.object(pipeline, "fetch_text_cached", AsyncMock(return_value=(INI, False))), \
             patch.object(pipeline, "MihomoChecker") as checker, \
             patch.object(pipeline, "_write_output", side_effect=write):
            for index, record in enumerate(records.values(), 1):
                record.update(fixed_exit=True, exit_ip=f'8.8.4.{index}')
            checker.return_value.check_all.side_effect = lambda _: records
            report = await pipeline.run_pipeline(self.cfg, pipeline.ServiceState())
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["connectivity_skipped"], ["美国 RackNerd 01"])
        self.assertEqual(report["connectivity_skipped_count"], 1)
        self.assertEqual(report["connectivity_skip_keywords"], ["racknerd"])
        doc = yaml.safe_load(Path(self.cfg.output_path).read_text(encoding="utf-8"))
        self.assertEqual(sorted(p["server"] for p in doc["proxies"]), ["node1.invalid", "node2.invalid"])


class SkipSettingsTests(ConfigFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.cfg.save()
        stack = ExitStack()
        self.addCleanup(stack.close)
        for key, value in {"CFG": self.cfg, "STATE": pipeline.ServiceState(),
                           "_admin_password": "preview"}.items():
            stack.enter_context(patch.object(web, key, value))
        self.start = stack.enter_context(patch.object(web, "_start_run", return_value=True))
        stack.enter_context(patch.object(web, "reschedule"))
        self.client = TestClient(web.app)
        self.addCleanup(self.client.close)
        self.client.auth = (web.ADMIN_USER, "preview")
        self.client.headers["X-Requested-With"] = "XMLHttpRequest"

    def test_default_save_normalizes_and_reloads(self):
        self.assertEqual(self.client.get("/api/config").json()["connectivity_skip_keywords"], ["racknerd"])
        r = self.client.put("/api/config", json={"run_now": False,
                            "connectivity_skip_keywords": [" racknerd ", "", "RackNerd", "BWG"]})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(Config.load(self.cfg.path).data["connectivity_skip_keywords"], ["racknerd", "BWG"])
        r = self.client.put("/api/config", json={"run_now": False, "connectivity_skip_keywords": []})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(Config.load(self.cfg.path).data["connectivity_skip_keywords"], [])

    def test_batch_limit_default_persistence_and_validation(self):
        config = self.client.get("/api/config?summary=true").json()
        self.assertEqual(config["connectivity_batch_size"], 50)
        self.assertEqual(Config(data={}, path=self.cfg.path).connectivity_batch_size, 50)
        for size in (1, 500, 75):
            response = self.client.put("/api/config", json={"run_now": False, "connectivity_batch_size": size})
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(Config.load(self.cfg.path).connectivity_batch_size, size)
        for value in (True, False, 0, -1, 501, 1.5, "50"):
            response = self.client.put("/api/config", json={"run_now": False, "connectivity_batch_size": value})
            self.assertIn(response.status_code, (400, 422), response.text)
            self.assertEqual(self.cfg.connectivity_batch_size, 75)
            self.assertEqual(Config.load(self.cfg.path).connectivity_batch_size, 75)
        self.start.assert_not_called()

    def test_invalid_values_rejected_without_mutation(self):
        original = copy.deepcopy(self.cfg.data)
        for value in ("racknerd", [1], ["x" * 65], ["k"] * 51):
            r = self.client.put("/api/config", json={"connectivity_skip_keywords": value})
            self.assertIn(r.status_code, (400, 422), r.text)
            self.assertEqual(self.cfg.data, original)
        self.start.assert_not_called()
