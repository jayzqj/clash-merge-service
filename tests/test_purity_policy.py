"""Filter by current or historical scores without bypassing availability rules."""
import copy
import json
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import AsyncMock, patch

import yaml
from fastapi.testclient import TestClient

from app import pipeline, score_cache, web
from app.availability import load_availability, update_availability
from app.config import Config, DEFAULTS
from app.fetcher import FetchError
from app.fixed_exit import _ipquery_result
from app.groups import low_purity_members
from app.merge import dedup_key, prefix_purity_names, sort_by_purity
from app.purity_history import apply_history, filter_by_purity, published_scores
from app.ippure import CF_SCORE_METHOD


def node(index=0, **extra):
    return {"name": f"日本 {index}", "type": "ss", "server": f"node{index}.invalid",
            "port": 443, "cipher": "aes-128-gcm", "password": "test-secret", **extra}


def result(p, score=None, attempts=3, connected=True):
    return {dedup_key(p): {"connected": connected, "measured": score is not None, "score": score,
                          "attempts": attempts, "country": "JP"}}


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


class HistoryTests(ConfigFixture, unittest.TestCase):
    def test_cf_history_ignored_while_purity_score_preserved(self):
        p = node()
        key = dedup_key(p)
        history_path = self.root / "purity_history.json"
        from app.purity_history import _key
        history_path.write_text(json.dumps({
            _key(p): {"score": 35, "purity_measured_at": score_cache.now_cst().isoformat(),
                       "cf_score": 84, "cf_method": CF_SCORE_METHOD, "ig_score": 92},
        }), encoding="utf-8")
        rec = apply_history(self.cfg, [p], {key: {"measured": False}})[key]
        self.assertEqual(rec["score"], 35)
        self.assertNotIn("cf_score", rec)
        self.assertNotIn("ig_score", rec)
        cleaned = json.loads(history_path.read_text(encoding="utf-8"))
        self.assertNotIn("cf_score", next(iter(cleaned.values())))
        self.assertNotIn("ig_score", next(iter(cleaned.values())))

    def test_failure_reuses_score_across_restart_and_rename_without_resetting_failures(self):
        p = node()
        apply_history(self.cfg, [p], result(p, 5))
        self.cfg.save()
        cfg = Config.load(self.cfg.path)
        renamed = dict(p, name="日本 renamed")
        for failures in (1, 2, 3):
            current = result(renamed, connected=False)
            history = apply_history(cfg, [renamed], current)
            rec = history[dedup_key(p)]
            self.assertEqual(rec["score"], 5)
            self.assertFalse(rec["measured"])
            self.assertIsNone(current[dedup_key(p)]["score"])
            kept, _ = update_availability(cfg, load_availability(cfg), [renamed], history)
            self.assertEqual(len(kept), 0)
            self.assertEqual(load_availability(cfg)[dedup_key(p)]["fails"], failures)
        apply_history(cfg, [p], result(p, 40))
        rec = apply_history(cfg, [p], result(p))[dedup_key(p)]
        self.assertEqual(rec["score"], 40)
        text = (self.root / "purity_history.json").read_text(encoding="utf-8")
        self.assertNotIn("test-secret", text)
        self.assertNotIn(p["server"], text)

    def test_connection_changes_do_not_reuse_history(self):
        p = node()
        apply_history(self.cfg, [p], result(p, 0))
        changed = dict(p, password="changed-secret")
        rec = apply_history(self.cfg, [changed], result(changed))[dedup_key(changed)]
        self.assertIsNone(rec["score"])

    def test_undated_published_scores_cannot_seed_history(self):
        p = node()
        Path(self.cfg.output_path).write_text(yaml.safe_dump({
            "proxies": [dict(p, name="84-0% 日本 old", **{"dialer-proxy": "front"})]}))
        rec = apply_history(self.cfg, [p], result(p, attempts=0))[dedup_key(p)]
        self.assertIsNone(rec["score"])
        self.assertNotIn("cf_score", rec)
        self.assertFalse(rec["measured"])
        self.assertEqual(rec["attempts"], 0)

    def test_old_httpx_cloudflare_history_is_invalidated_without_losing_purity(self):
        p = node()
        history_path = self.root / "purity_history.json"
        from app.purity_history import _key
        history_path.write_text(json.dumps({
            _key(p): {"score": 35, "purity_measured_at": score_cache.now_cst().isoformat(),
                       "cf_score": 99, "measured_at": "old"},
        }), encoding="utf-8")

        rec = apply_history(self.cfg, [p], result(p))[dedup_key(p)]

        self.assertEqual(rec["score"], 35)
        self.assertEqual(rec["score_source"], "history")
        self.assertNotIn("cf_score", rec)
        saved = json.loads(history_path.read_text(encoding="utf-8"))
        self.assertEqual(saved[_key(p)]["score"], 35)
        self.assertNotIn("cf_score", saved[_key(p)])

    def test_deprecated_cloudflare_settings_are_not_exposed_in_config(self):
        p = node()
        rec = apply_history(self.cfg, [p], {dedup_key(p): {"connected": True, "measured": False, "score": None, "cf_measured": True, "cf_score": 84, "cf_method": CF_SCORE_METHOD}})[dedup_key(p)]
        self.assertNotIn("cf_score", rec)
        self.assertIsNone(rec["score"])

    def test_bad_cache_does_not_stop_current_measurements(self):
        p = node()
        (self.root / "purity_history.json").write_text("broken JSON", encoding="utf-8")
        rec = apply_history(self.cfg, [p], result(p, 7))[dedup_key(p)]
        self.assertEqual(rec["score"], 7)
        self.assertTrue(rec["measured"])

    def test_filter_uses_history_including_boundary_and_zero(self):
        ps = [node(i) for i in range(5)]
        records = {}
        for p, score in zip(ps, [0, 15, 16, 5, None]):
            records.update(result(p, score))
        apply_history(self.cfg, ps, records)
        records.update(result(ps[3]))
        records = apply_history(self.cfg, ps, records)
        self.cfg.data.update(purity_filter_enabled=True, purity_threshold=15)
        kept, stats = filter_by_purity(self.cfg, ps, records)
        self.assertEqual(kept, [ps[0], ps[1], ps[3]])
        self.assertEqual(stats["purity_filter_excluded"], 2)
        self.cfg.data["purity_threshold"] = 0
        self.assertEqual(filter_by_purity(self.cfg, ps, records)[0], ps[:1])
        self.cfg.data["purity_filter_enabled"] = False
        kept, _ = filter_by_purity(self.cfg, ps, records)
        self.assertEqual(kept, ps)
        named, stats = prefix_purity_names(sort_by_purity(kept, records), records)
        self.assertEqual([p["name"].split()[0] for p in named[:4]], ["0%", "5%", "15%", "16%"])
        self.assertEqual(stats["purity_reused"], 1)
        self.assertEqual(stats["unmeasured_kept"], 1)

    def test_ipquery_fallback_on_rate_limit_without_polluting_history(self):
        p_ok = node(0)
        p_cool = node(1)
        p_mismatch_ip = node(2)
        p_no_rl = node(3)
        ps = [p_ok, p_cool, p_mismatch_ip, p_no_rl]
        records = {
            dedup_key(p_ok): {
                "connected": True, "measured": False, "score": None, "exit_ip": "8.8.8.8",
                "rate_limited": True, "ipquery": {"ip": "8.8.8.8", "risk_score": 10},
            },
            dedup_key(p_cool): {
                "connected": True, "measured": False, "score": None, "exit_ip": "8.8.4.4",
                "score_cooldown": {"seconds": 20, "rate_limited": True}, "ipquery": {"ip": "8.8.4.4", "risk_score": 12},
            },
            dedup_key(p_mismatch_ip): {
                "connected": True, "measured": False, "score": None, "exit_ip": "1.1.1.1",
                "rate_limited": True, "ipquery": {"ip": "9.9.9.9", "risk_score": 5},
            },
            dedup_key(p_no_rl): {
                "connected": True, "measured": False, "score": None, "exit_ip": "4.2.2.1",
                "rate_limited": False, "ipquery": {"ip": "4.2.2.1", "risk_score": 5},
            },
        }
        applied = apply_history(self.cfg, ps, records)
        self.assertEqual(applied[dedup_key(p_ok)]["score"], 10)
        self.assertEqual(applied[dedup_key(p_ok)]["score_source"], "ipquery_fallback")
        self.assertEqual(applied[dedup_key(p_cool)]["score"], 12)
        self.assertEqual(applied[dedup_key(p_cool)]["score_source"], "ipquery_fallback")
        self.assertIsNone(applied[dedup_key(p_mismatch_ip)]["score"])
        self.assertIsNone(applied[dedup_key(p_no_rl)]["score"])

        # Must NOT persist ipquery_fallback scores into purity_history.json.
        persisted = json.loads((self.root / "purity_history.json").read_text(encoding="utf-8"))
        self.assertEqual(persisted, {})

        # Fallback scores pass filter_by_purity when within threshold.
        self.cfg.data.update(purity_filter_enabled=True, purity_threshold=15)
        kept, _ = filter_by_purity(self.cfg, ps, applied)
        self.assertEqual(kept, [p_ok, p_cool])

        # Disabled when purity_enabled=False.
        self.cfg.data["purity_enabled"] = False
        applied_off = apply_history(self.cfg, [p_ok], {dedup_key(p_ok): dict(records[dedup_key(p_ok)])})
        self.assertIsNone(applied_off[dedup_key(p_ok)]["score"])

    def test_mismatched_score_after_exit_change_cannot_reappear_on_reapply(self):
        proxy = node()
        key = dedup_key(proxy)
        first = dict(connected=True, exit_ip="8.8.8.8", fixed_exit=True, measured=True, score=3)
        apply_history(self.cfg, [proxy], {key: first})
        self.assertEqual(published_scores(self.cfg, [proxy])[key]["score"], 3)
        migrated = dict(connected=True, exit_ip="9.9.9.9", dynamic_exit_passed=True,
                        measured=False, score=None, purity_ip_mismatch=True, purity_mismatch_ip="8.8.8.8")
        scored = apply_history(self.cfg, [proxy], {key: migrated})
        self.assertIsNone(scored[key]["score"])
        renamed = dict(proxy, name="?% JP 9.9.9.9")
        records = published_scores(self.cfg, [renamed])
        self.assertIsNone(records[key].get("score"))
        self.assertEqual(low_purity_members([renamed], {renamed["name"]: records[key].get("score")}), [])

    def test_forwarded_rate_limit_details_and_unscored_group_membership(self):
        self.cfg.data.update(purity_filter_enabled=True, purity_keep_unscored_on_rate_limit=True)
        ps = [node(i) for i in range(7)]
        ip = "8.8.4.4"
        query = _ipquery_result({"ip": ip, "risk": {"risk_score": 0, "is_datacenter": False}})
        limited = {"source": "评分接口", "status": 429, "exit_ip": ip}
        rec = dict(connected=True, exit_ip=ip, ipquery=query, score_failures=[limited])
        records = {
            dedup_key(ps[0]): rec,
            dedup_key(ps[1]): dict(rec, ipquery=None, score_failures=[
                dict(limited, status=403, reason="评分接口 · HTTP 403 Cloudflare 验证页")]),
            dedup_key(ps[2]): dict(rec, score_failures=[dict(limited, status=403)]),
            dedup_key(ps[3]): dict(rec, purity_mismatch_ip="9.9.9.9", measured=True, score=4),
            dedup_key(ps[4]): dict(rec, connected=False),
            dedup_key(ps[5]): dict(connected=True, exit_ip=ip, ipquery=query, score_cooldown={"seconds": 5}),
            dedup_key(ps[6]): dict(connected=True, exit_ip=ip, ipquery=query,
                                   score_cooldown={"seconds": 5, "rate_limited": False}),
        }
        scored = apply_history(self.cfg, ps, records)
        kept, stats = filter_by_purity(self.cfg, ps, scored)
        self.assertEqual(kept, ps[:2])
        self.assertEqual(stats["purity_rate_limit_kept"], 1)
        self.assertEqual(scored[dedup_key(ps[0])]["score_source"], "ipquery_fallback")
        named, _ = prefix_purity_names(kept, scored)
        self.assertTrue(named[0]["name"].startswith("Q0% "))
        self.assertEqual(low_purity_members(named, {named[0]["name"]: 0}), [])
        self.assertEqual(published_scores(self.cfg, named)[dedup_key(ps[0])]["score_source"], "ipquery_fallback")
        self.assertEqual(json.loads((self.root / "purity_history.json").read_text()), {})
        self.cfg.data["purity_enabled"] = False
        off = apply_history(self.cfg, ps, scored)
        self.assertEqual(filter_by_purity(self.cfg, ps, off)[0], [])

    def test_filter_by_purity_optional_keep_unscored_on_rate_limit(self):
        p_rl = node(0)
        p_cd = node(1)
        p_plain_none = node(2)
        p_high = node(3)
        ps = [p_rl, p_cd, p_plain_none, p_high]
        records = {
            dedup_key(p_rl): {"connected": True, "score": None, "rate_limited": True},
            dedup_key(p_cd): {"connected": True, "score": None, "score_cooldown": {"seconds": 15, "rate_limited": True}},
            dedup_key(p_plain_none): {"connected": True, "score": None, "score_cooldown": {"seconds": 15, "rate_limited": False}},
            dedup_key(p_high): {"connected": True, "score": 80, "rate_limited": True},
        }
        self.cfg.data.update(purity_filter_enabled=True, purity_threshold=15)
        kept_default, stats_default = filter_by_purity(self.cfg, ps, records)
        self.assertEqual(kept_default, [])
        self.assertEqual(stats_default["purity_rate_limit_kept"], 0)

        self.cfg.data["purity_keep_unscored_on_rate_limit"] = True
        kept_rl, stats_rl = filter_by_purity(self.cfg, ps, records)
        self.assertEqual(kept_rl, [p_rl, p_cd])
        self.assertEqual(stats_rl["purity_rate_limit_kept"], 2)
        self.assertEqual(stats_rl["purity_filter_excluded"], 2)


class SettingsTests(ConfigFixture, unittest.TestCase):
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

    def test_default_save_reload_disable_and_decimal_threshold(self):
        self.assertFalse(self.client.get("/api/config").json()["purity_filter_enabled"])
        for threshold in (0, 15, 15.5, 100):
            r = self.client.put("/api/config", json={
                "purity_filter_enabled": True, "purity_threshold": threshold})
            self.assertEqual(r.status_code, 200, r.text)
            saved = Config.load(self.cfg.path).data
            self.assertTrue(saved["purity_filter_enabled"])
            self.assertEqual(saved["purity_threshold"], threshold)
        r = self.client.put("/api/config", json={"purity_filter_enabled": False})
        self.assertEqual(r.status_code, 200)
        saved = self.client.get("/api/config").json()
        self.assertFalse(saved["purity_filter_enabled"])
        self.assertEqual(saved["purity_threshold"], 100)

    def test_cloudflare_setting_defaults_on_and_can_be_disabled(self):
        current = self.client.get("/api/config").json()
        self.assertNotIn("cloudflare_enabled", current)
        self.assertNotIn("cloudflare_ig_enabled", current)
        self.assertNotIn("linuxdo_purity_threshold", current)
        # Sending retired keys is smoothly ignored without mutating config.
        response = self.client.put("/api/config", json={
            "cloudflare_enabled": False, "cloudflare_ig_enabled": False, "run_now": False})
        self.assertEqual(response.status_code, 200, response.text)
        saved = Config.load(self.cfg.path).data
        self.assertNotIn("cloudflare_enabled", saved)
        self.assertNotIn("cloudflare_ig_enabled", saved)
        self.start.assert_not_called()

    def test_invalid_settings_never_mutate_live_or_saved_config(self):
        original = copy.deepcopy(self.cfg.data)
        on_disk = self.cfg.path.read_bytes()
        for body in [{"purity_threshold": x} for x in (-1, 101, "15%", "", True)] + [
            {"purity_enabled": False, "purity_filter_enabled": True}]:
            r = self.client.put("/api/config", json=body)
            self.assertIn(r.status_code, (400, 422), r.text)
            self.assertEqual(self.cfg.data, original)
            self.assertEqual(self.cfg.path.read_bytes(), on_disk)
        self.start.assert_not_called()


class PipelineTests(ConfigFixture, unittest.IsolatedAsyncioTestCase):
    async def test_score_switches_refresh_names_without_changing_cache_or_groups(self):
        proxy = node(server="1.1.1.1")
        records = result(proxy, 0)
        records[dedup_key(proxy)].update(exit_ip="1.1.1.1", cf_measured=True, cf_score=81,
                                         cf_method=CF_SCORE_METHOD, ig_measured=True, ig_score=92)
        _, doc = await self.run_round([proxy], records)
        original = doc["proxies"][0]["name"]
        # Stage 1: only IPPure fraudScore prefix is emitted.
        self.assertTrue(original.startswith("0% "))
        base = original.split(" ", 1)[1]
        self.cfg.data.update(purity_enabled=False)
        report, doc = await self.run_round([proxy], result(proxy, attempts=0))
        self.assertEqual(doc["proxies"][0]["name"], base)
        self.assertEqual(report["purity_prefixed"], 0)
        history = self.root / "purity_history.json"
        saved = history.read_bytes()
        ini = "[custom]\ncustom_proxy_group=🚀 手动选择`select`.*\nruleset=🚀 手动选择,[]FINAL\n"
        with patch.object(pipeline, "fetch_text_cached", AsyncMock(return_value=(ini, False))), \
             patch.object(pipeline, "_write_output", AsyncMock()) as write:
            for purity, prefix in ((True, "0% "), (False, "")):
                self.cfg.data.update(purity_enabled=purity)
                report = await pipeline.reapply_rules(self.cfg, pipeline.ServiceState())
                self.assertTrue(report["ok"], report)
                doc = write.await_args.args[1]
                self.assertEqual(doc["proxies"][0]["name"], prefix + base)
                self.assertEqual(report["low_purity_members"], 1)
                self.assertEqual(history.read_bytes(), saved)
                Path(self.cfg.output_path).write_text(yaml.safe_dump(doc), encoding="utf-8")

    async def run_round(self, ps, records, during_check=None, *, ini_cached=False):
        async def write(cfg, doc):
            Path(cfg.output_path).write_text(yaml.safe_dump(doc), encoding="utf-8")

        def check(_):
            if during_check:
                during_check()
            for index, record in enumerate(records.values(), 1):
                record.update(fixed_exit=True)
                record.setdefault('exit_ip', '1.1.1.1' if len(records) == 1 else f'8.8.4.{index}')
            return records

        ini = "[custom]\ncustom_proxy_group=🚀 手动选择`select`.*\nruleset=🚀 手动选择,[]FINAL\n"
        with patch.object(pipeline, "fetch_subscription", AsyncMock(return_value=copy.deepcopy(ps))), \
             patch.object(pipeline, "fetch_text_cached", AsyncMock(return_value=(ini, ini_cached))), \
             patch.object(pipeline, "MihomoChecker") as checker, \
             patch.object(pipeline, "_write_output", side_effect=write):
            checker.return_value.check_all.side_effect = check
            report = await pipeline.run_pipeline(self.cfg, pipeline.ServiceState())
        self.assertTrue(report["ok"], report)
        return report, yaml.safe_load(Path(self.cfg.output_path).read_text(encoding="utf-8"))

    async def test_ig_with_same_verified_exit_is_reused(self):
        # Stage 1: IG is retired from main flow; only IPPure fraudScore prefix is reused.
        proxy = node(server="1.1.1.1")
        records = result(proxy, 5)
        records[dedup_key(proxy)].update(cf_measured=True, cf_score=84,
                                         cf_method=CF_SCORE_METHOD,
                                         ig_measured=True, ig_score=99)
        self.cfg.data.update(purity_filter_enabled=True, purity_threshold=5)
        report, doc = await self.run_round([proxy], records)
        self.assertNotIn("ig_prefixed", report)
        self.assertTrue(doc["proxies"][0]["name"].startswith("5% "))
        report, doc = await self.run_round([proxy], result(proxy))
        self.assertTrue(doc["proxies"][0]["name"].startswith("5% "))

    async def test_full_round_reuses_then_filters_and_restores_on_success(self):
        ps = [node(i) for i in range(3)]
        initial = {k: v for p, score in zip(ps, [5, 15, 70]) for k, v in result(p, score).items()}
        await self.run_round(ps, initial)
        failed = {**initial, **result(ps[0])}
        report, doc = await self.run_round(ps, failed)
        self.assertEqual(report["purity_reused"], 1)
        self.assertEqual(report["purity_measured"], 2)
        self.assertTrue(doc["proxies"][0]["name"].startswith("5% "))
        self.cfg.data.update(purity_filter_enabled=True, purity_threshold=15)
        report, doc = await self.run_round(ps, failed)
        self.assertEqual(report["purity_reused"], 1)
        self.assertEqual([p["server"] for p in doc["proxies"]], [ps[0]["server"], ps[1]["server"]])
        report, doc = await self.run_round(ps, initial)
        self.assertEqual(len(doc["proxies"]), 2)

    async def test_deliberate_small_and_empty_output_are_published(self):
        ps = [node(i) for i in range(30)]
        records = {k: v for p in ps for k, v in result(p, 70).items()}
        await self.run_round(ps, records)
        self.cfg.data.update(purity_filter_enabled=True, purity_threshold=15,
                             use_remote_subconverter=True)
        records.update(result(ps[0], 5))
        report, doc = await self.run_round(ps, records)
        self.assertEqual(len(doc["proxies"]), 1)
        self.assertEqual(report["purity_filter_excluded"], 29)
        records.update(result(ps[0], 70))
        report, doc = await self.run_round(ps, records)
        self.assertEqual(doc["proxies"], [])
        self.assertEqual(report["purity_filter_excluded"], 30)
        names = {g["name"] for g in doc["proxy-groups"]} | {"DIRECT", "REJECT"}
        for group in doc["proxy-groups"]:
            self.assertTrue(set(group["proxies"]) <= names)

    async def test_connectivity_failure_is_excluded_immediately_despite_history(self):
        p = node()
        await self.run_round([p], result(p, 5))
        self.cfg.data["purity_filter_enabled"] = True
        for failures in (1, 2, 3):
            report, doc = await self.run_round([p], result(p, connected=False))
            self.assertEqual(len(doc["proxies"]), 0)
        self.assertEqual(report["availability_omitted"], 1)

    async def test_missing_or_high_history_is_excluded_and_current_score_wins(self):
        ps = [node(i) for i in range(3)]
        await self.run_round(ps, {**result(ps[0], 70), **result(ps[1], 5), **result(ps[2])})
        self.cfg.data["purity_filter_enabled"] = True
        report, doc = await self.run_round(ps, {
            **result(ps[0]), **result(ps[1], 40), **result(ps[2])})
        self.assertEqual(doc["proxies"], [])
        self.assertEqual(report["purity_filter_excluded"], 3)

    async def test_skipped_nodes_keep_current_historical_and_missing_scores(self):
        self.cfg.data["connectivity_skip_keywords"] = ["免测"]
        ps = [node(i, name=f"美国 免测 {i}") if i < 3 else node(i)
              for i in range(6)]
        previous = result(ps[1], 80)
        previous[dedup_key(ps[1])]['exit_ip'] = '8.8.4.2'
        apply_history(self.cfg, [ps[1]], previous)
        records = {}
        for i, (p, score) in enumerate(zip(ps, [90, None, None, 90, None, 15])):
            records.update(result(p, score))
            if i < 3:
                records[dedup_key(p)]["connectivity_skipped"] = True
        self.cfg.data.update(purity_filter_enabled=True, purity_threshold=15)

        report, doc = await self.run_round(ps, records)

        published = {p["server"]: p for p in doc["proxies"]}
        self.assertEqual(set(published), {ps[i]["server"] for i in (0, 1, 2, 5)})
        self.assertTrue(published[ps[0]["server"]]["name"].startswith("90% "))
        self.assertTrue(published[ps[1]["server"]]["name"].startswith("80% "))
        self.assertEqual(report["purity_reused"], 1)
        self.assertEqual(report["connectivity_skipped_count"], 3)
        self.assertEqual(report["purity_filter_kept"], 4)
        self.assertEqual(report["purity_filter_excluded"], 2)

    async def test_mid_round_settings_save_waits_for_next_round(self):
        p = node()
        def change():
            self.cfg.data.update(purity_filter_enabled=True, purity_threshold=15)
        _, doc = await self.run_round([p], result(p, 70), during_check=change)
        self.assertEqual(len(doc["proxies"]), 1)
        _, doc = await self.run_round([p], result(p, 70))
        self.assertEqual(doc["proxies"], [])

    async def test_protocol_exclusion_before_testing_and_empty_output(self):
        ps = [node(i) for i in range(30)]
        records = {k: v for p in ps for k, v in result(p, 5).items()}
        await self.run_round(ps, records)
        self.cfg.data['excluded_protocols'] = [ps[0]['type']]
        report, doc = await self.run_round(ps, {})
        self.assertEqual(report['protocol_excluded'], 30)
        self.assertEqual(report['connectivity_total'], 0)
        self.assertEqual(doc['proxies'], [])
        self.assertEqual(report['ordinary_nodes_out'], 0)
        self.assertEqual(report['static_nodes_out'], 0)

    async def test_cached_rules_notification_omits_source_details(self):
        self.cfg.data.update(notify_enabled=True, wechat_webhook="https://example.invalid/webhook")
        node_us = node()
        with patch.object(pipeline, "send_wechat", AsyncMock(return_value=True)) as send:
            await self.run_round([node_us], result(node_us, 5), ini_cached=True)
        message = send.await_args.args[1]
        self.assertIn("缓存的规则模板", message)
        self.assertNotIn(self.cfg.ini_url, message)

    async def test_success_notification_uses_round_filter_and_actual_next_schedule(self):
        self.cfg.data.update(notify_enabled=True, wechat_webhook="https://example.invalid/webhook",
                             purity_filter_enabled=True, purity_threshold=15)
        def change_interval():
            self.cfg.data.update(interval_seconds=7200, purity_threshold=30)
        p = node()
        with patch.object(pipeline, "send_wechat", AsyncMock(return_value=True)) as send:
            report, _ = await self.run_round([p], result(p, 5), during_check=change_interval)
        message = send.await_args.args[1]
        self.assertIn(f"下次执行：{report['next_run']}", message)
        self.assertRegex(message, r"用时：\d+(?:\.\d+)? 分钟")
        self.assertIn("发布 1", message)
        for removed in ("各步节点数量", "排除明细", "纯净度过滤：", "执行时段", "发送方", "秒"):
            self.assertNotIn(removed, message)
        persisted = json.loads((self.root / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(persisted["next_run"], report["next_run"])
        self.assertEqual(persisted["last_run"]["interval_seconds"], 7200)

    async def test_early_failure_notification_includes_settings_and_next_schedule(self):
        self.cfg.data.update(subscriptions=[], notify_enabled=True,
                             wechat_webhook="https://example.invalid/webhook",
                             purity_filter_enabled=False, purity_threshold=12.5)
        state = pipeline.ServiceState()
        with patch.object(pipeline, "send_wechat", AsyncMock(return_value=True)) as send:
            report = await pipeline.run_pipeline(self.cfg, state)
        self.assertFalse(report["ok"])
        message = send.await_args.args[1]
        self.assertIn("步骤：fetch", message)
        self.assertIn(f"下次执行：{state.next_run}", message)
        self.assertRegex(message, r"用时：\d+(?:\.\d+)? 分钟")
        self.assertNotIn("各步节点数量", message)
        self.assertNotIn("发送方", message)

    def test_guard_still_rejects_unexpected_empty_and_source_collapse(self):
        Path(self.cfg.output_path).write_text(yaml.safe_dump({"proxies": [node(i) for i in range(100)]}))
        for doc, report in [({"proxies": []}, {}), ({"proxies": [node()]}, {}),
                            ({"proxies": []}, {"purity_filter_enabled": True,
                             "purity_filter_excluded": 3, "purity_filter_kept": 0})]:
            with self.assertRaises(FetchError):
                pipeline._guard_output(self.cfg, doc, report)


if __name__ == "__main__":
    unittest.main()
