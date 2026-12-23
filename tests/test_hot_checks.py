import copy
import os
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import ExitStack, closing
from pathlib import Path
from unittest.mock import patch

import yaml

from app import pipeline
from app.config import Config, DEFAULTS
from app.decision_store import DecisionRecorder, get_run_funnel, telemetry_path
from app.merge import config_id, dedup_key


class HotChecks(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.output = root / "output" / "out.yaml"
        self.cfg = Config(dict(
            DEFAULTS, interval_seconds=300, full_scan_interval_seconds=1800,
            execution_start="00:00", execution_end="23:59", notify_enabled=False,
            purity_enabled=False, purity_attr_mode="exit_only", included_countries=["JP"],
            output_path=str(self.output), mihomo_workdir=str(root),
            mihomo_bin=os.getenv("MIHOMO_BIN") or shutil.which("clash-merge-mihomo") or "mihomo",
            subscriptions=[{"id": "a", "url": "https://a.invalid/token-secret"}],
        ), root / "config.json")
        self.db = telemetry_path(self.cfg.path)
        self.nodes = [dict(name=f"JP {i}", type="ss", server=f"edge{i}.invalid", port=i,
                           cipher="aes-128-gcm", password="fixture-secret") for i in range(1, 4)]
        self.down = {3}
        self.checked = []
        self.failed_sources = set()

        async def fetch(url, client, *, sub_id, **kwargs):
            if sub_id in self.failed_sources:
                raise OSError("offline")
            return copy.deepcopy(self.nodes)

        rules = "[custom]\ncustom_proxy_group=Test`select`.*\nruleset=Test,[]FINAL\n"
        stack.enter_context(patch.object(pipeline, "fetch_subscription", fetch))
        stack.enter_context(patch.object(pipeline, "fetch_text_cached", return_value=(rules, False)))
        stack.enter_context(patch.object(pipeline.MihomoChecker, "check_all", side_effect=self.check))

    def check(self, proxies):
        self.checked = [p["port"] for p in proxies]
        results = {}
        for p in proxies:
            up = p["port"] not in self.down
            results[dedup_key(p)] = dict(
                connected=up, fixed_exit=up, exit_ip="1.1.1.1" if up else None,
                country="JP", connectivity_attempts=3, connectivity_successes=3 if up else 0,
                delay_ms=p["port"] * 50)
        return results

    async def scan(self, *, hot=False, manual=False, ok=True):
        report = await pipeline.run_pipeline(self.cfg, pipeline.ServiceState(), manual=manual)
        self.assertEqual(report["ok"], ok, report.get("error"))
        self.assertEqual(report["hot_check"], hot)
        self.assertEqual(self.checked, [1, 2] if hot else [p["port"] for p in self.nodes])
        self.assertEqual(report["hot_check_saved"], int(hot))
        return report

    def change_history(self, sql):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute(sql)
            conn.commit()

    def test_interval_validation(self):
        self.assertEqual(DEFAULTS["full_scan_interval_seconds"], 0)
        for value in (0, 300, 604800, -1, 299, 604801, True, False, 300.0, "300", None):
            self.cfg.data["full_scan_interval_seconds"] = value
            invalid = any("full_scan_interval_seconds" in e for e in self.cfg.validate())
            self.assertEqual(invalid, type(value) is not int or value not in (0, 300, 604800), repr(value))

    async def test_manual_expiry_and_disabled(self):
        await self.scan()
        await self.scan(hot=True)
        self.change_history("UPDATE runs SET finished_at='2000-01-01 00:00:00' WHERE rowid=1")
        await self.scan()
        await self.scan(manual=True)
        await self.scan(hot=True)
        for interval in (0, 300, 301):
            self.cfg.data["full_scan_interval_seconds"] = interval
            await self.scan()
            await self.scan(hot=interval > 300)

    async def test_standby_promotion_and_empty_guard(self):
        await self.scan()
        winner = yaml.safe_load(self.output.read_text(encoding="utf-8"))["proxies"][0]["port"]
        self.down.add(winner)
        await self.scan(hot=True)
        standby = self.nodes[2 - winner]
        self.assertEqual(DecisionRecorder(self.cfg).previous_winners(), {config_id(standby)})
        previous = self.output.read_bytes()
        self.assertEqual(yaml.safe_load(previous)["proxies"][0]["port"], standby["port"])
        stages = get_run_funnel(self.db)["stages"]
        self.assertEqual(next(s["input"] for s in stages if s["stage"] == "exit_history"), 2)
        with closing(sqlite3.connect(self.db)) as conn:
            rows = conn.execute("SELECT config_id FROM publish_decisions WHERE run_id = "
                                "(SELECT run_id FROM runs ORDER BY rowid DESC LIMIT 1)").fetchall()
            self.assertNotIn((config_id(self.nodes[2]),), rows)
            dump = " ".join(conn.iterdump())
            self.assertNotIn("fixture-secret", dump)
            self.assertNotIn("token-secret", dump)
        self.down.add(standby["port"])
        await self.scan(hot=True, ok=False)
        self.assertEqual(self.output.read_bytes(), previous)
        self.down = {3}
        await self.scan()

    async def test_hot_collapse_preserves_output_and_forces_full_recovery(self):
        self.cfg.data["exit_dedup_enabled"] = False
        self.nodes = [dict(self.nodes[0], name=f"JP {i}", port=i, server=f"edge{i}.invalid")
                      for i in range(1, 22)]
        self.down = {21}
        await self.scan()
        previous = self.output.read_bytes()
        self.assertEqual(len(yaml.safe_load(previous)["proxies"]), 20)

        self.down = set(range(2, 22))
        report = await pipeline.run_pipeline(self.cfg, pipeline.ServiceState())
        self.assertTrue(report["hot_check"])
        self.assertEqual(report["connectivity_excluded"], 19)
        self.assertEqual(report["proxies_out"], 1)
        self.assertFalse(report["ok"])
        self.assertEqual(report["failed_step"], "guard")
        self.assertEqual(self.output.read_bytes(), previous)

        self.down = {21}
        await self.scan()
        self.down = set(range(2, 22))
        await self.scan(manual=True)
        self.assertEqual(len(yaml.safe_load(self.output.read_bytes())["proxies"]), 1)

    async def test_input_changes_and_partial_sources(self):
        self.cfg.data["purity_attr_mode"] = "shadow"
        await self.scan()
        await self.scan(hot=True)
        self.cfg.data["exit_policy"] = "fixed"
        await self.scan()
        self.nodes[2]["password"] = "rotated"
        await self.scan()
        self.cfg.subscriptions.append({"id": "b", "url": "https://b.invalid/feed"})
        self.failed_sources.add("b")
        await self.scan()
        self.failed_sources.clear()
        await self.scan()
        await self.scan(hot=True)

    async def test_missing_or_invalid_history(self):
        await self.scan()
        for sql in ("DELETE FROM publish_decisions WHERE decision_role='standby'",
                    "UPDATE runs SET early_finish=1",
                    "UPDATE runs SET metrics_json='bad'",
                    "UPDATE runs SET finished_at=NULL",
                    "DELETE FROM runs"):
            self.change_history(sql)
            await self.scan()

    async def test_partial_scan_cannot_reset_baseline_and_missing_samples_keep_output(self):
        self.cfg.subscriptions.append({"id": "b", "url": "https://b.invalid/feed"})
        await self.scan()
        self.failed_sources.add("b")
        await self.scan()
        self.failed_sources.clear()
        previous = self.output.read_bytes()
        with patch.object(pipeline.MihomoChecker, "check_all", return_value={}) as check:
            report = await pipeline.run_pipeline(self.cfg, pipeline.ServiceState())
        self.assertTrue(report["hot_check"])
        self.assertEqual(len(check.call_args.args[0]), 2)
        self.assertFalse(report["ok"])
        self.assertEqual(report["failed_step"], "guard")
        self.assertEqual(self.output.read_bytes(), previous)
        await self.scan()
        await self.scan(hot=True)
