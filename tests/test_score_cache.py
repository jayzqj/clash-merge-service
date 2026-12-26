import copy
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import httpx
from curl_cffi import CurlOpt
import yaml
from fastapi.testclient import TestClient

from app import pipeline, web
from app.attribute_store import ExitAttributeStore
from app.config import Config, DEFAULTS
from app.decision_store import DecisionRecorder
from app.exit_probe import ExitProbeCoordinator
from app.fixed_exit import ExitHistory
from app.ig import IGRiskClient
from app.ippure import CF_SCORE_METHOD, CloudflareIPMismatch
from app.ippure_parser import parse_ippure_dual
from app.merge import dedup_key
from app.purity import MihomoChecker
from app.purity_history import apply_history, clear_score_cache, filter_by_purity, load_history, published_scores
from app.schedule import CST
from app.score_cache import ScoreCache, cache_counts


def node(name="JP01", port=443):
    return {"type": "vless", "name": name, "port": port, "server": "8.8.8.8"}


def reply(status=200, **kwargs):
    return httpx.Response(status, request=httpx.Request("GET", "https://fixture.invalid/score"), **kwargs)


class Fixture:
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        data = copy.deepcopy(DEFAULTS)
        data.update(notify_enabled=False, execution_start="00:00", execution_end="23:59",
                    mihomo_workdir=str(self.root), output_path=str(self.root / "output" / "test.yaml"),
                    subscriptions=[{"id": "test", "url": "https://fixture.invalid/sub"}])
        self.cfg = Config(data=data, path=self.root / "config.json")
        self.clock = stack.enter_context(patch("app.score_cache.now_cst"))
        self.clock.return_value = datetime(2026, 12, 12, 23, 59, 59, tzinfo=CST)
        stack.enter_context(patch("app.attribute_store.now_cst", self.clock))
        self.ip = "203.0.113.5"
        self.database = self.root / "ip_scores.sqlite3"
        self.stack = stack

    def next_day(self):
        self.clock.return_value += timedelta(seconds=1)


class CacheTests(Fixture, unittest.TestCase):
    def test_score_survives_midnight_without_attributes_and_expires_at_24_hours(self):
        with closing(ScoreCache(self.root)) as cache:
            cache._write(self.ip, "score", {"score": 0})
        self.next_day()
        with closing(ScoreCache(self.root)) as cache:
            coord = ExitProbeCoordinator(cache, None)
            fetch = Mock(return_value={"measured": False, "score": None})
            self.assertEqual(coord.probe_dual(self.ip, fetch)["score"], 0)
            self.clock.return_value += timedelta(hours=24, seconds=-2)
            self.assertEqual(coord.probe_dual(self.ip, fetch)["score"], 0)
            fetch.assert_not_called()
            self.next_day()
            self.assertIsNone(coord.probe_dual(self.ip, fetch)["score"])
            fetch.assert_called_once()

    def test_ippure_mismatch_uses_only_the_verified_exits_cached_score(self):
        self.cfg.data.update(exit_verification="optional", exit_policy="any", purity_enabled=True)
        checker = MihomoChecker(self.cfg)
        checker.exit_history = ExitHistory(self.cfg)
        checker.score_cache = self.stack.enter_context(closing(ScoreCache(self.root)))
        checker.probe_coordinator = ExitProbeCoordinator(checker.score_cache, None)
        proxy = node()
        key = dedup_key(proxy)
        ip = "1.1.1.1"
        old = {"exit_ip": ip, "measured": True, "score": 23}
        stamp = checker.score_cache._write(ip, "score", old)
        checker.score_cache._write("8.8.8.8", "score", {"score": 4})
        apply_history(self.cfg, [proxy], {key: old})
        self.clock.return_value += timedelta(hours=24)
        checker.exit_history.local_ip = "8.8.8.8"
        record = {"connected": True, "exit_samples": [[ip]],
                  "ipquery": {"ip": ip, "country": "JP", "asn": 13335, "organization": "Test ISP"}}
        mismatch = reply(json={"ip": "8.8.8.8", "fraudScore": 4, "countryCode": "US",
                               "isResidential": True, "isBroadcast": False})
        stale = {"status": "valid", "is_residential": True, "is_broadcast": False, "asn": 15169}
        with patch.object(checker.probe_coordinator, "_read_cached_attr", return_value=stale), \
                patch.object(checker, "_select"), patch.object(checker, "_info_once", return_value=mismatch):
            checker._score_connected(checker, proxy, record)
        self.assertEqual(record["attr_status"], "ip_mismatch")
        self.assertIsNone(record.get("score"))
        self.assertIsNone(record.get("is_residential"))
        self.assertIsNone(record.get("is_broadcast"))
        self.assertEqual((record["exit_ip"], record["country"], record["asn"]), (ip, "JP", 13335))
        checker.exit_history.verify([proxy], {key: record})
        self.assertTrue(record["fixed_exit"])
        self.assertEqual(record["attr_status"], "ip_mismatch")
        self.assertEqual(checker._backfill_purity({key: record}), 0)
        result = apply_history(self.cfg, [proxy], {key: record})[key]
        self.assertEqual((result["score"], result["score_source"]), (23, "expired_cache"))
        self.assertEqual(result["purity_measured_at"], stamp)
        self.assertFalse(result["measured"])
        self.assertEqual(result["attr_status"], "ip_mismatch")
        self.assertIsNone(result.get("is_residential"))
        self.assertIsNone(result.get("is_broadcast"))
        self.assertEqual(checker.score_cache._read(ip, "score"), (23, None, stamp))
        self.assertIsNone(checker.score_cache.fresh_score(ip))
        for item in (dict(record, exit_unverified=True), dict(record, exit_local_only=True),
                     dict(record, exit_rejection="unknown"), dict(record, exit_ip=None),
                     dict(record, exit_ip="1.1.1.2")):
            result = apply_history(self.cfg, [proxy], {key: item})[key]
            self.assertIsNone(result["score"])
            self.assertEqual(result["score_source"], "none")

    def test_expired_ippure_precedes_ipquery_and_respects_filter_refresh_and_clear(self):
        proxy = node(name="Q3% JP 2001:0db8::1")
        key = dedup_key(proxy)
        ip = "2001:db8::1"
        with closing(ScoreCache(self.root)) as cache:
            stamp = cache._write(ip, "score", {"score": 95})
        self.clock.return_value += timedelta(days=90)
        self.cfg.data.update(purity_filter_enabled=True, purity_threshold=60,
                             purity_keep_unscored_on_rate_limit=True)
        failed = {"connected": True, "exit_ip": ip, "rate_limited": True,
                  "ipquery": {"ip": ip, "risk_score": 3}}
        records = apply_history(self.cfg, [proxy], {key: failed})
        self.assertEqual(filter_by_purity(self.cfg, [proxy], records)[0], [])
        for result in (records[key], published_scores(self.cfg, [proxy])[key]):
            self.assertEqual((result["score"], result["score_source"]), (95, "expired_cache"))
            self.assertEqual(result["purity_measured_at"], stamp)
            self.assertFalse(result["measured"])
        for disabled in ({"purity_attr_mode": "exit_only"}, {"purity_enabled": False}):
            with patch.dict(self.cfg.data, disabled):
                self.assertIsNone(apply_history(self.cfg, [proxy], {key: failed})[key]["score"])
                self.assertNotEqual(published_scores(self.cfg, [proxy])[key].get("score_source"), "expired_cache")
        live = dict(failed, measured=True, score=0)
        updated = apply_history(self.cfg, [proxy], {key: live})[key]
        self.assertEqual((updated["score"], updated["score_source"]), (0, "current"))
        self.assertEqual(apply_history(self.cfg, [proxy], {key: failed})[key]["score"], 0)
        self.assertEqual(published_scores(self.cfg, [proxy])[key]["score"], 0)
        clear_score_cache(self.cfg, ip)
        for result in (apply_history(self.cfg, [proxy], {key: failed})[key],
                       published_scores(self.cfg, [proxy])[key]):
            self.assertEqual((result["score"], result["score_source"]), (3, "ipquery_fallback"))

    def test_invalid_or_future_timestamps_are_not_expired_measurements(self):
        proxy = node(name=f"JP {self.ip}")
        key = dedup_key(proxy)
        with closing(ScoreCache(self.root)) as cache:
            cache._write(self.ip, "score", {"score": 8})
        with closing(sqlite3.connect(self.database)) as db:
            for stamp in ("bad", "2025-01-01T00:00:00", (self.clock.return_value + timedelta(days=1)).isoformat()):
                with db:
                    db.execute("UPDATE scores SET checked_at = ?", (stamp,))
                records = apply_history(self.cfg, [proxy], {key: {"connected": True, "exit_ip": self.ip}})
                self.assertIsNone(records[key]["score"])
                self.assertIsNone(published_scores(self.cfg, [proxy])[key].get("score"))

    def test_shared_exit_is_probed_once_across_concurrent_workers_and_restart(self):
        with closing(ScoreCache(self.root)) as cache:
            barrier = threading.Barrier(4)
            probe = Mock(return_value={"measured": True, "score": 0, "country": "JP", "exit_ip": "2001:db8::5"})

            def check(address):
                barrier.wait(timeout=5)
                return cache.check(address, "score", probe)

            with ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(check, ["2001:db8::5", "2001:0db8::0005"] * 2))
            probe.assert_called_once()
            self.assertEqual(sum(item["score_source"] == "daily" for item in results), 3)
        with closing(ScoreCache(self.root)) as cache:
            hit = cache.check("2001:db8::5", "score", probe)
            self.assertEqual((hit["score"], hit["country"], hit["score_source"]), (0, "JP", "daily"))
            probe.assert_called_once()

    def test_partial_success_keeps_each_timestamp_and_retries_only_failed_metric(self):
        cf = Mock(side_effect=[{"cf_measured": True, "cf_score": 55, "cf_exit_ip": self.ip,
                                "cf_method": CF_SCORE_METHOD}, {},
                               {"cf_measured": True, "cf_score": 0, "cf_exit_ip": self.ip,
                                "cf_method": CF_SCORE_METHOD}])
        ig = Mock(side_effect=[{"ig_measured": True, "ig_score": 1, "ig_exit_ip": self.ip},
                               {"ig_measured": True, "ig_score": 99, "ig_exit_ip": self.ip}])
        with closing(ScoreCache(self.root)) as cache:
            cache.check(self.ip, "cf_score", cf)
            cache.check(self.ip, "ig_score", ig)
            self.next_day()
            fallback = cache.check(self.ip, "cf_score", cf)
            self.assertEqual((fallback["cf_score_source"], fallback["cf_score"]), ("history", 55))
            self.assertEqual(cache.check(self.ip, "ig_score", ig)["ig_score"], 99)
            with closing(sqlite3.connect(self.database)) as connection:
                days = dict(connection.execute("SELECT metric, substr(checked_at,1,10) FROM scores"))
            self.assertEqual(days, {"cf_score": "2026-12-12", "ig_score": "2026-12-13"})
            self.assertEqual(cache.check(self.ip, "cf_score", cf)["cf_score"], 0)
            self.assertEqual(cache.check(self.ip, "ig_score", ig)["ig_score_source"], "daily")
            self.assertEqual(cf.call_count, 3)
            self.assertEqual(ig.call_count, 2)

    def test_invalid_or_wrong_method_scores_cannot_poison_cache(self):
        with closing(ScoreCache(self.root)) as cache:
            cache.check(self.ip, "cf_score", lambda: {"cf_measured": True, "cf_method": "obsolete",
                                                       "cf_score": 42, "cf_exit_ip": self.ip})
            cache.check(self.ip, "ig_score", lambda: {"ig_measured": True, "ig_score": 0, "ig_exit_ip": self.ip})
            cache.check(self.ip, "score", lambda: {"measured": True, "score": True, "exit_ip": self.ip})
            mismatch = cache.check(self.ip, "ig_score", lambda: {"ig_measured": True, "ig_score": 22,
                                                                  "ig_exit_ip": "203.0.113.6"})
            self.assertTrue(mismatch["ig_ip_mismatch"])
            self.assertIsNone(mismatch["ig_score"])
            with closing(sqlite3.connect(self.database)) as connection:
                self.assertEqual(connection.execute("SELECT count(*) FROM scores").fetchone()[0], 0)

    def test_unavailable_database_keeps_live_checks(self):
        self.database.write_bytes(b"this is not a sqlite database")
        with closing(ScoreCache(self.root)) as cache:
            record = cache.check(self.ip, "score", lambda: {"measured": True, "score": 7, "exit_ip": self.ip})
            self.assertTrue(cache.failed)
            self.assertEqual(record["score_source"], "current")

    def test_trace_uses_selected_node_and_ignores_invalid_ip(self):
        checker = MihomoChecker(self.cfg)
        with patch.object(checker, "_select") as select, patch("app.purity.curl_requests.Session") as client:
            response = client.return_value.__enter__.return_value.get.return_value
            response.status_code = 200
            response.text = "ip=2001:0db8::5\nloc=jp\ncolo=NRT\n"
            self.assertEqual(checker._exit_trace(node()), ("2001:db8::5", "JP"))
            client.return_value.__enter__.return_value.get.assert_called_once_with("https://www.cloudflare.com/cdn-cgi/trace")
            select.assert_called_once_with("JP01")
            self.assertEqual(client.call_args.kwargs["proxy"], f"socks5://127.0.0.1:{checker.mixed_port}")
            self.assertEqual(client.call_args.kwargs["curl_options"], {CurlOpt.IPRESOLVE: 1, CurlOpt.NOPROXY: b""})
            self.assertFalse(client.call_args.kwargs["trust_env"])
            response.text = "ip=invalid\nloc=US\n"
            self.assertEqual(checker._exit_trace(node()), (None, None))

    def test_exit_selection_failure_never_uses_previous_node(self):
        checker = MihomoChecker(self.cfg)
        record = {}
        with patch.object(checker, "_select", side_effect=httpx.ConnectError("private")), \
                patch.object(checker, "_score_session") as session:
            self.assertEqual(checker._exit_trace(node(), record), (None, None))
            session.assert_not_called()
        self.assertEqual(record["exit_error"], "切换节点失败 (ConnectError)")


class ClearCacheTests(Fixture, unittest.TestCase):
    endpoint = "/api/score-cache/clear"

    def setUp(self):
        super().setUp()
        self.state = pipeline.ServiceState(next_run="2026-12-13 07:00:00", last_run={"cache_hit_nodes": 3})
        self.stack.enter_context(patch.dict(os.environ, {"CLASH_MERGE_DESKTOP": "0"}))
        for key, value in {"CFG": self.cfg, "STATE": self.state, "_admin_password": "preview"}.items():
            self.stack.enter_context(patch.object(web, key, value))
        self.client = TestClient(web.app)
        self.addCleanup(self.client.close)
        self.client.auth = (web.ADMIN_USER, "preview")
        self.client.headers["X-Requested-With"] = "XMLHttpRequest"

    def seed(self):
        proxies = [node(port=port) for port in (443, 444, 445)]
        records = {}
        with closing(ScoreCache(self.root)) as cache:
            for proxy, ip in zip(proxies, (self.ip, self.ip, "2001:db8::6")):
                result = {"measured": True, "score": 24, "exit_ip": ip, "cf_measured": True,
                          "cf_score": 28, "cf_exit_ip": ip, "cf_method": CF_SCORE_METHOD,
                          "ig_score": 19, "ig_measured": True, "ig_exit_ip": ip}
                for field in ("score", "cf_score", "ig_score"):
                    cache.check(ip, field, lambda: dict(result))
                records[dedup_key(proxy)] = result
        apply_history(self.cfg, proxies, records)
        return proxies

    def test_unscored_batch_shows_exact_exit_cache_and_recovers_old_mismatch_evidence(self):
        with closing(ScoreCache(self.root)) as cache:
            stamp = cache._write(self.ip, "score", {"score": 95})
        self.clock.return_value += timedelta(hours=24)
        with closing(ExitAttributeStore(self.root)) as attributes:
            payload = parse_ippure_dual({"ip": self.ip, "isResidential": True, "isBroadcast": False})
            self.assertTrue(attributes.upsert(payload.attributes))
        cached = self.client.get("/api/exit-attributes").json()["items"][0]
        self.assertEqual(cached["score_checked_at"], stamp)
        self.assertFalse(cached["score_fresh"])
        self.assertEqual(cached["attr_status"], "valid")

        recorder = DecisionRecorder(self.cfg)
        for port in (443, 444, 445):
            proxy = node(port=port)
            recorder.register_proxy(proxy, source_id="test")
            # Old batches only kept the mismatch in the probe observations.
            record = {"exit_ip": self.ip, "dynamic_exit_passed": True, "purity_ip_mismatch": port != 445}
            recorder.record_probe(proxy, record)
            recorder.record_winner(proxy, record)
        self.assertTrue(recorder.flush({}, ok=True))
        url = "/api/nodes?role=ip_mismatch&unscored_only=true&size=1"
        result = self.client.get(url).json()
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["facets"]["by_role"]["attr_incomplete"], 1)
        self.assertEqual(result["facets"]["by_source"][0]["ip_mismatch"], 2)
        self.assertEqual(result["facets"]["by_attr_status"]["ip_mismatch"], 2)
        self.assertEqual(self.client.get("/api/nodes?attr_status=ip_mismatch").json()["total"], 2)
        row = result["items"][0]
        self.assertEqual(row["attr_status"], "ip_mismatch")
        self.assertIsNone(row["purity_score"])
        self.assertEqual(row["cached_score"], {"score": 95, "checked_at": stamp, "fresh": False})
        detail = self.client.get("/api/nodes/" + row["config_id"]).json()
        self.assertEqual(detail["purity"]["cached_score"], row["cached_score"])
        self.assertEqual(detail["attributes"]["status"], "ip_mismatch")
        self.assertIsNone(detail["purity"]["fraud_score"])

        with closing(ScoreCache(self.root)) as cache:
            cache._write(self.ip, "score", {"score": 0})
        updated = self.client.get(url).json()["items"][0]
        self.assertIsNone(updated["purity_score"])
        self.assertEqual(updated["cached_score"]["score"], 0)
        self.assertTrue(updated["cached_score"]["fresh"])
        self.assertEqual(self.client.get("/api/nodes?score_max=100").json()["total"], 0)

    def test_external_ippure_score_ingest_accepts_single_and_batch_and_checks_auth(self):
        self.stack.enter_context(patch.object(web, "now_cst", self.clock))
        token = web._score_ingest_api_token()
        config = self.client.get("/api/config")
        self.assertEqual(config.status_code, 200)
        self.assertEqual(config.json()["score_ingest_api_auth"], {
            "header_name": web.SCORE_INGEST_API_HEADER, "token": token
        })
        endpoint = "/api/ippure-scores"
        headers = {web.SCORE_INGEST_API_HEADER: token}
        self.assertEqual(self.client.post(endpoint, json={
            "scores": [{"ip": "2001:db8::1", "score": 0}]
        }).status_code, 401)
        updated_at = self.clock.return_value.isoformat()
        response = self.client.post(endpoint, headers=headers, json={
            "scores": [{"ip": "2001:0db8::1", "score": 0, "updated_at": updated_at},
                       {"ip": "192.0.2.10", "score": 62, "updated_at": updated_at}]
        })
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["accepted"], 2)
        with closing(ScoreCache(self.root)) as cache:
            self.assertEqual(cache.fresh_score("2001:db8::1")[0], 0)
            self.assertEqual(cache.fresh_score("192.0.2.10")[0], 62)
        updated = self.client.post(endpoint, headers=headers, json={
            "scores": [{"ip": "192.0.2.10", "score": 19, "updated_at": updated_at}]
        })
        self.assertEqual(updated.status_code, 200)
        duplicate = self.client.post(endpoint, headers=headers, json={
            "scores": [{"ip": "192.0.2.10", "score": 1, "updated_at": updated_at},
                       {"ip": "192.0.2.10", "score": 2, "updated_at": updated_at}]
        })
        self.assertEqual(duplicate.status_code, 400)
        with closing(ScoreCache(self.root)) as cache:
            self.assertEqual(cache.fresh_score("192.0.2.10")[0], 19)
        self.state.running = True
        self.assertEqual(self.client.post(endpoint, headers=headers, json={
            "scores": [{"ip": "192.0.2.11", "score": 10, "updated_at": updated_at}]
        }).status_code, 409)

    def test_external_score_overrides_node_history_and_preserves_reapply_exit(self):
        self.stack.enter_context(patch.object(web, "now_cst", self.clock))
        proxy = self.seed()[0]
        with closing(ScoreCache(self.root)) as cache:
            cache._write(self.ip, "score", {"score": 24, "country": "JP"})
        key = dedup_key(proxy)
        before = load_history(self.cfg)
        response = self.client.post("/api/ippure-scores",
                                    headers={web.SCORE_INGEST_API_HEADER: web._score_ingest_api_token()},
                                    json={"scores": [{"ip": self.ip, "score": 62,
                                                       "updated_at": self.clock.return_value.isoformat()}]})
        self.assertEqual(response.status_code, 200, response.text)
        saved = response.json()
        self.assertFalse(saved["subscription_updated"])
        self.assertTrue(saved["saved_only"])
        self.assertTrue(saved["refresh_on_subscription_pull"])
        self.assertEqual(datetime.fromisoformat(saved["expires_at"])
                         - datetime.fromisoformat(saved["saved_at"]), timedelta(hours=24))
        self.assertEqual(saved["items"][0]["updated_at"], self.clock.return_value.isoformat())
        self.assertEqual(load_history(self.cfg), before)
        for record in ({"connected": False, "measured": False},
                       {"connected": True, "exit_ip": self.ip, "measured": False}):
            result = apply_history(self.cfg, [proxy], {key: record})[key]
            self.assertEqual(result["score"], 62)
            self.assertEqual(result["purity_measured_at"], saved["items"][0]["updated_at"])
            self.assertFalse(result["measured"])
        renamed = dict(proxy, name=f"24% JP {self.ip}")
        published = published_scores(self.cfg, [renamed])[key]
        self.assertEqual(published["score"], 62)
        self.assertEqual(published["exit_ip"], self.ip)
        self.assertEqual(published["purity_measured_at"], saved["items"][0]["updated_at"])
        self.assertEqual(published["country"], "JP")

    def test_published_subscription_pull_refreshes_scores_once_after_ingest(self):
        self.stack.enter_context(patch.object(web, "now_cst", self.clock))
        token = "A" * 43
        self.stack.enter_context(patch.dict(os.environ, {"CLASH_MERGE_SUB_TOKEN": token}))
        proxy = node(name=f"24% 🇯🇵 日本01 {self.ip}")
        output = Path(self.cfg.output_path)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(yaml.safe_dump({"proxies": [proxy], "proxy-groups": []}), encoding="utf-8")
        response = self.client.post("/api/ippure-scores",
                                    headers={web.SCORE_INGEST_API_HEADER: web._score_ingest_api_token()},
                                    json={"scores": [{"ip": self.ip, "score": 62,
                                                       "updated_at": self.clock.return_value.isoformat()}]})
        self.assertTrue(response.json()["saved_only"])
        self.assertFalse(self.state.running)
        self.state.running = True
        blocked = self.client.get(f"/subscription/{token}/jay_filtered.yaml")
        self.assertEqual(blocked.status_code, 503)
        self.state.running = False
        minimal_ini = "[custom]\nruleset=🎯 全球直连,[]FINAL\n"
        fetch_ini = AsyncMock(return_value=(minimal_ini, False))
        with patch("app.pipeline.fetch_text_cached", new=fetch_ini), patch(
                "app.pipeline.run_process",
                return_value=SimpleNamespace(returncode=0, stdout="", stderr="")):
            first = self.client.get(f"/subscription/{token}/jay_filtered.yaml")
            self.assertEqual(first.status_code, 200, first.text)
            self.assertIn("62%", first.text)
            second = self.client.get(f"/subscription/{token}/jay_filtered.yaml")
            self.assertEqual(second.status_code, 200, second.text)
            self.assertIn("62%", second.text)
        fetch_ini.assert_awaited_once()

    def test_subscription_and_node_decisions_use_expired_scores_without_repeated_refreshes(self):
        token = "A" * 43
        self.stack.enter_context(patch.dict(os.environ, {"CLASH_MERGE_SUB_TOKEN": token}))
        with closing(ScoreCache(self.root)) as cache:
            cache._write(self.ip, "score", {"score": 95})
            cache._write("1.1.1.1", "score", {"score": 0})
        self.clock.return_value += timedelta(days=3)
        proxies = [node(f"🇯🇵 日本01 {self.ip}"), node("Q8% 🇯🇵 日本 RackNerd 1.1.1.1", 444)]
        output = Path(self.cfg.output_path)
        output.parent.mkdir()
        output.write_text(yaml.safe_dump({"proxies": proxies, "proxy-groups": []}), encoding="utf-8")
        fetch_ini = AsyncMock(return_value=("[custom]\nruleset=🎯 全球直连,[]FINAL\n", False))
        with patch("app.pipeline.fetch_text_cached", new=fetch_ini), patch(
                "app.pipeline.run_process", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")):
            for _ in range(2):
                response = self.client.get(f"/subscription/{token}/jay_filtered.yaml")
                self.assertEqual(response.status_code, 200, response.text)
                published = yaml.safe_load(response.text)["proxies"]
                self.assertEqual([p["name"].split()[0] for p in published], ["95%", "0%"])
        fetch_ini.assert_awaited_once()
        self.assertEqual(self.client.get("/api/nodes?unscored_only=true").json()["total"], 0)
        row, = self.client.get("/api/nodes?score_min=95").json()["items"]
        self.assertEqual((row["exit_ip"], row["purity_source"], row["purity_score"]),
                         (self.ip, "expired_cache", 95))
        detail = self.client.get("/api/nodes/" + row["config_id"]).json()
        self.assertEqual(detail["purity"]["source"], "expired_cache")
        self.assertEqual(detail["purity"]["fraud_score"], 95)

    def test_invalid_external_batch_never_writes_partial_scores(self):
        token = web._score_ingest_api_token()
        headers = {web.SCORE_INGEST_API_HEADER: token}
        invalid_items = [
            {"ip": "invalid", "score": 5},
            {"ip": "192.0.2.11", "score": -1},
            {"ip": "192.0.2.11", "score": 101},
            {"ip": "192.0.2.11", "score": True},
            {"ip": "192.0.2.11", "score": 1.5},
        ]
        for invalid in invalid_items:
            with self.subTest(invalid=invalid):
                response = self.client.post("/api/ippure-scores", headers=headers, json={
                    "scores": [{"ip": "192.0.2.10", "score": 0,
                                "updated_at": self.clock.return_value.isoformat()},
                               {**invalid, "updated_at": self.clock.return_value.isoformat()}]})
                self.assertEqual(response.status_code, 400)
                with closing(ScoreCache(self.root)) as cache:
                    self.assertIsNone(cache.fresh_score("192.0.2.10"))
        duplicate = self.client.post("/api/ippure-scores", headers=headers, json={
            "scores": [{"ip": "2001:db8::1", "score": 1,
                        "updated_at": self.clock.return_value.isoformat()},
                       {"ip": "2001:0db8::1", "score": 2,
                        "updated_at": self.clock.return_value.isoformat()}]})
        self.assertEqual(duplicate.status_code, 400)

    def test_external_updated_at_controls_each_score_expiry(self):
        self.stack.enter_context(patch.object(web, "now_cst", self.clock))
        token = web._score_ingest_api_token()
        headers = {web.SCORE_INGEST_API_HEADER: token}
        recent = (self.clock.return_value - timedelta(hours=1)).isoformat()
        old = (self.clock.return_value - timedelta(hours=23)).isoformat()
        response = self.client.post("/api/ippure-scores", headers=headers, json={
            "scores": [
                {"ip": "192.0.2.20", "score": 4, "updated_at": recent},
                {"ip": "192.0.2.21", "score": 8, "updated_at": old},
            ]
        })
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["saved_at"], self.clock.return_value.isoformat())
        self.assertEqual(body["expires_at"], (self.clock.return_value + timedelta(hours=1)).isoformat())
        by_ip = {item["ip"]: item for item in body["items"]}
        self.assertEqual(by_ip["192.0.2.20"]["updated_at"], recent)
        self.assertEqual(by_ip["192.0.2.21"]["updated_at"], old)
        with closing(ScoreCache(self.root)) as cache:
            self.assertEqual(cache._read("192.0.2.20", "score")[2], recent)
            self.assertEqual(cache._read("192.0.2.21", "score")[2], old)

    def test_external_updated_at_must_be_recent_and_timezone_aware(self):
        self.stack.enter_context(patch.object(web, "now_cst", self.clock))
        token = web._score_ingest_api_token()
        headers = {web.SCORE_INGEST_API_HEADER: token}
        base = {"ip": "192.0.2.22", "score": 3}
        for stamp in (
            self.clock.return_value.replace(tzinfo=None).isoformat(),
            (self.clock.return_value - timedelta(hours=24)).isoformat(),
            (self.clock.return_value + timedelta(seconds=1)).isoformat(),
        ):
            with self.subTest(stamp=stamp):
                response = self.client.post("/api/ippure-scores", headers=headers, json={
                    "scores": [{**base, "updated_at": stamp}]
                })
                self.assertEqual(response.status_code, 400)

    def test_legacy_scores_use_published_names(self):
        proxies = self.seed()
        history = load_history(self.cfg)
        for entry in history.values():
            entry.pop("name")
        (self.root / "purity_history.json").write_text(json.dumps(history))
        output = Path(self.cfg.output_path)
        output.parent.mkdir(exist_ok=True)
        output.write_text(yaml.safe_dump({"proxies": [dict(proxies[0], name="published")]}))
        result = self.client.get("/api/score-cache?q=published").json()
        self.assertEqual([row["ip"] for row in result["items"]], [self.ip])

    def test_filter_before_paging_and_sort_missing_last(self):
        url = "/api/score-cache"
        with closing(ScoreCache(self.root)) as cache:
            for index, (country, score) in enumerate([("US", 50), ("JP", 20), ("US", 0), ("US", 10)]):
                ip = f"192.0.2.{index}"
                cache.check(ip, "score", lambda: dict(exit_ip=ip, measured=True, score=score, country=country))
        # Stage 1: score-only list ignores legacy cf_score/ig_score rows
        self.client.post(url, json={"ip": self.ip, "ig_score": 99})
        self.assertEqual([row.get("score") for row in self.client.get(url).json()["items"]], [0, 10, 20, 50])
        page = self.client.get(url + "?country=US&comparison=lt&threshold=50&size=1&page=2").json()
        self.assertEqual(page["countries"], ["JP", "US"])
        self.assertEqual((page["total"], page["items"][0]["score"]), (2, 10))
        self.assertEqual(self.client.get(url + "?comparison=gt&threshold=0").json()["total"], 3)
        self.assertEqual(self.client.get(url + "?threshold=0").json()["total"], 0)
        self.assertGreaterEqual(self.client.get(url + "?threshold=101").status_code, 400)

    def test_manage_shared_scores(self):
        self.seed()
        url = "/api/score-cache"
        page = self.client.get(url, params={"q": "jp01", "page": 2, "size": 1}).json()
        self.assertEqual((page["total"], page["page"], len(page["items"])), (2, 2, 1))
        data = {"ip": "2001:0db8::9", "score": 0}
        self.assertEqual(self.client.post(url, json=data).status_code, 200)
        self.assertEqual(self.client.post(url, json=data).status_code, 409)
        self.assertEqual(self.client.get(url + "?q=db8::9").json()["items"][0]["score"], 0)
        self.next_day()
        edit = {"ip": self.ip, "score": 0, "cf_score": 28}
        self.assertEqual(self.client.put(url, json=edit).status_code, 200)
        with closing(ScoreCache(self.root)) as cache:
            self.assertEqual(cache.check(self.ip, "score")["score_source"], "daily")
        changed = [item for item in load_history(self.cfg).values() if item["score"] == 0]
        self.assertEqual(len(changed), 2)
        self.assertTrue(all("ig_score" not in item for item in changed))
        self.assertEqual(self.client.put(url, json=dict(edit, ig_score=100)).status_code, 400)
        self.state.running = True
        self.assertEqual(self.client.put(url, json=edit).status_code, 409)

    def test_clear_all_removes_old_and_current_scores_without_changing_subscription_or_plan(self):
        proxies = self.seed()
        self.next_day()
        output = Path(self.cfg.output_path)
        output.parent.mkdir()
        published = yaml.safe_dump({"proxies": [dict(proxies[0], name="28-IG19-24% JP")]})
        output.write_text(published, encoding="utf-8")
        availability = self.root / "availability.json"
        availability.write_text('{"tracked":1}', encoding="utf-8")
        before = self.state.status()
        with patch.object(web, "_spawn") as spawn:
            response = self.client.post(self.endpoint, json={"scope": "all"})
            spawn.assert_not_called()
        self.assertEqual(response.json(), {"ok": True, "cleared": 6, "history_cleared": 3})
        self.assertEqual(self.state.status(), before)
        self.assertEqual(output.read_text(encoding="utf-8"), published)
        self.assertEqual(availability.read_text(encoding="utf-8"), '{"tracked":1}')
        self.assertEqual(load_history(self.cfg), {})
        with closing(sqlite3.connect(self.database)) as database:
            self.assertEqual(database.execute("SELECT count(*) FROM scores").fetchone()[0], 0)
        self.assertEqual(self.client.post(self.endpoint, json={"scope": "all"}).json(),
                         {"ok": True, "cleared": 0, "history_cleared": 0})

    def test_empty_cache_clear_blocks_bootstrap_from_old_subscription(self):
        output = Path(self.cfg.output_path)
        output.parent.mkdir()
        output.write_text(yaml.safe_dump({"proxies": [node("24% JP")]}), encoding="utf-8")
        self.assertEqual(load_history(self.cfg), {})
        self.assertEqual(self.client.post(self.endpoint, json={"scope": "all"}).status_code, 200)
        self.assertEqual(load_history(self.cfg), {})

    def test_single_exit_clears_shared_history_and_keeps_other_ips(self):
        proxies = self.seed()
        response = self.client.post(self.endpoint, json={"scope": "ip", "ip": f" ::ffff:{self.ip} "})
        self.assertEqual(response.json(), {"ok": True, "cleared": 3, "history_cleared": 2})
        with closing(ScoreCache(self.root)) as cache:
            self.assertEqual(cache.check(self.ip, "score"), {})
            self.assertEqual(cache.check("2001:db8::6", "score")["score"], 24)
        records = apply_history(self.cfg, proxies, {})
        for proxy in proxies[:2]:
            self.assertIsNone(records[dedup_key(proxy)]["score"])
        self.assertEqual(records[dedup_key(proxies[2])]["score"], 24)
        response = self.client.post(self.endpoint, json={"scope": "ip", "ip": "2001:0db8::6"})
        self.assertEqual(response.json(), {"ok": True, "cleared": 3, "history_cleared": 1})

    def test_requires_admin_csrf_explicit_scope_and_idle_round(self):
        self.seed()
        payload = {"scope": "all"}
        self.assertEqual(self.client.post(self.endpoint, auth=None, json=payload).status_code, 401)
        self.assertEqual(self.client.post(self.endpoint, json=payload, headers={"X-Requested-With": ""}).status_code, 403)
        for invalid in ({}, {"scope": "wrong"}, {"scope": "ip"}, {"scope": "ip", "ip": " "},
                        {"scope": "ip", "ip": "all"}, {"scope": "all", "ip": self.ip},
                        {"scope": "all", "exit_ip": self.ip}):
            with self.subTest(invalid=invalid):
                self.assertEqual(self.client.post(self.endpoint, json=invalid).status_code, 400)
        with self.state.lock:
            self.assertEqual(self.client.post(self.endpoint, json=payload).status_code, 409)
        self.state.running = True
        self.assertEqual(self.client.post(self.endpoint, json=payload).status_code, 409)
        self.assertEqual(clear_score_cache(self.cfg, None), {"cleared": 6, "history_cleared": 3})

    def test_history_write_error_rolls_back_deletion_and_releases_lock(self):
        self.seed()
        with patch("app.purity_history.os.replace", side_effect=PermissionError("private details")):
            response = self.client.post(self.endpoint, json={"scope": "all"})
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("private details", response.text)
        self.assertFalse(self.state.lock.locked())
        self.assertEqual(self.client.post(self.endpoint, json={"scope": "all"}).json(),
                         {"ok": True, "cleared": 6, "history_cleared": 3})


class ScoringRoundTests(Fixture, unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        super().setUp()

        def start(checker, proxies):
            checker.proc = Mock()
            checker.proc.poll.return_value = None
            return True

        def connections(proxies):
            return {proxy["name"]: 12 for proxy in proxies}

        self.stack.enter_context(patch.object(MihomoChecker, "start", start))
        self.samples = self.stack.enter_context(patch('app.purity.sample_exit', side_effect=lambda worker, proxy:
                                       [[f"8.8.4.{proxy['port'] % 250}"] * 3] * 2))
        self.stack.enter_context(patch('app.fixed_exit.public_ip', side_effect=lambda value:
                                       value if value and ':' not in value else None))
        self.stack.enter_context(patch.object(MihomoChecker, "stop"))
        self.stack.enter_context(patch.object(MihomoChecker, "_select"))
        self.probes = self.stack.enter_context(patch.object(MihomoChecker, "connection_batch", side_effect=connections))
        self.trace_patch = patch.object(MihomoChecker, "_exit_trace", return_value=(self.ip, "JP"))
        self.trace = self.trace_patch.start()
        self.addCleanup(self.trace_patch.stop)
        self.info = self.stack.enter_context(patch.object(MihomoChecker, "_info_once", return_value=reply(json={
            "fraudScore": 0, "countryCode": "JP", "ip": self.ip})))
        self.cf = Mock()
        self.ig = Mock()
        self.fetch = self.stack.enter_context(patch.object(pipeline, "fetch_subscription", AsyncMock()))
        ini = "[custom]\ncustom_proxy_group=all`select`.*\nruleset=all,[]FINAL\n"
        self.stack.enter_context(patch.object(pipeline, "fetch_text_cached", AsyncMock(return_value=(ini, False))))
        self.write = self.stack.enter_context(patch.object(pipeline, "_write_output", AsyncMock()))

    def run_checks(self, proxies):
        results = MihomoChecker(self.cfg).check_all(proxies)
        return apply_history(self.cfg, proxies, results)

    def test_ipv6_without_score_returns_partial_attributes_without_retry(self):
        # Stage 1 dual-track: missing fraudScore on valid IPv6 response returns partial attributes immediately.
        ipv6 = "2001:db8::1"
        self.trace.return_value = (ipv6, "JP")
        self.info.return_value = reply(json={"ip": ipv6, "countryCode": "JP"})
        record = self.run_checks([node()])[dedup_key(node())]
        self.assertEqual(self.info.call_count, 1)
        self.assertEqual(record["exit_ip"], ipv6)
        self.assertIsNone(record["score"])
        self.assertEqual(record["attr_status"], "partial")

    def test_ipv4_transport_failure_keeps_native_fallback(self):
        self.info.side_effect = [httpx.ConnectError("offline"), self.info.return_value]
        record = self.run_checks([node()])[dedup_key(node())]
        self.assertEqual([item.kwargs["ipv4"] for item in self.info.call_args_list], [True, False])
        self.assertTrue(record["measured"])

    def test_challenge_stops_retry_and_applies_default_cooldown(self):
        # Stage 1 Wave 2A fix: 403 Challenge without Retry-After applies default 30s cooldown.
        self.cfg.data["purity_workers"] = 1
        self.info.side_effect = [reply(403, text="<title>Just a moment...</title>"), self.info.return_value]
        checker = MihomoChecker(self.cfg)
        records = checker.check_all([node(), node("JP02", 444)])
        first = records[dedup_key(node())]
        self.assertEqual(self.info.call_count, 1)
        self.assertEqual(first["attempts"], 1)
        self.assertIn("Cloudflare 验证页", first["score_error"])
        self.assertIsNotNone(checker.purity_cooldown.remaining(self.ip))

    def test_challenge_header_stops_retry_without_borrowing_other_exit(self):
        self.cfg.data["purity_workers"] = 1
        self.trace.side_effect = [("203.0.113.9", "JP"), (self.ip, "JP")]
        self.info.side_effect = [reply(403, headers={"cf-mitigated": "challenge"}), self.info.return_value]
        records = self.run_checks([node(), node("JP02", 444)])
        self.assertIsNone(records[dedup_key(node())]["score"])
        self.assertEqual(self.info.call_count, 2)

    async def full_round(self, proxies, *, exits=None):
        self.fetch.return_value = proxies
        if self.cfg.data.get('purity_enabled'):
            self.samples.side_effect = None if exits is None else [[[address] * 3] * 2 for address in exits]
            self.samples.return_value = [[self.ip] * 3] * 2
        report = await pipeline.run_pipeline(self.cfg, pipeline.ServiceState())
        self.assertTrue(report["ok"], report)
        return report, self.write.await_args.args[1]["proxies"]

    async def test_exit_fallback_report_and_node_details(self):
        self.cfg.data.update(purity_enabled=False, cloudflare_enabled=False, purity_workers=1,
                             included_countries=["JP"], purity_filter_enabled=False)
        self.trace_patch.stop()
        self.samples.side_effect = [[[address] * 3] * 2 for address in
                                    ('203.0.113.1', self.ip, '8.8.4.1', '8.8.4.2', '203.0.113.4')]
        with (patch.object(MihomoChecker, "_score_session") as session,
              patch("app.purity.lookup_mmdb_country", side_effect=lambda ip, dirs: {"8.8.4.1": "JP"}.get(ip))):
            get = session.return_value.__enter__.return_value.get
            get.side_effect = [
                reply(text="ip=203.0.113.1\nloc=JP"),
                reply(text="ip=203.0.113.2\nloc=XX"), reply(json={"ip": self.ip, "country_code": "jp"}),
                httpx.ReadTimeout("private"), reply(json={"ip": "2606:4700::1", "country_code": "US"}),
                reply(403), reply(text="invalid json"),
                reply(text="ip=203.0.113.4"), reply(json={"ip": "bad", "country_code": "JP"}),
            ]
            report, proxies = await self.full_round([node(f"relay-{index}", 440 + index) for index in range(5)])
        self.assertEqual(len(proxies), 3)
        self.assertEqual(report["country_unresolved"], 2)
        self.assertEqual([report[key] for key in ("exit_lookup_total", "exit_trace_success", "exit_ipsb_success",
                                                "exit_lookup_failed", "exit_missing_ip", "exit_missing_country")],
                         [5, 1, 1, 2, 0, 2])
        self.assertEqual(report["exit_mmdb_success"], 1)
        self.assertTrue(any(p["name"].endswith(" 8.8.4.1") for p in proxies))
        self.assertEqual(sum(call.args[0] == "https://api.ip.sb/geoip" for call in get.call_args_list), 4)
        self.assertNotIn("private", str(report["exit_errors"]))
        with patch.object(web, "_state") as state:
            state.return_value.status.return_value = {"last_run": report}
            state.return_value.last_run = report
            summary = (await web.api_status(summary=True))["last_run"]
            self.assertNotIn("exit_errors", summary)
            self.assertEqual(summary["exit_error_nodes"], 2)
            reason = summary["exit_error_groups"][0]["reason"]
            details = await web.api_purity_errors(report["started_at"], reason, metric="exit")
            self.assertEqual(details["items"], [report["exit_errors"][0]])
        self.info.assert_not_called()
        self.cf.assert_not_called()
        self.ig.assert_not_called()

    def test_backup_uses_its_own_ip_for_scoring(self):
        self.trace_patch.stop()
        with patch.object(MihomoChecker, "_score_session") as session:
            session.return_value.__enter__.return_value.get.side_effect = [
                reply(text="ip=203.0.113.2"), reply(json={"ip": self.ip, "country_code": "JP"})]
            record = self.run_checks([node()])[dedup_key(node())]
        self.assertEqual((record["exit_ip"], record["exit_lookup"]), (self.ip, "ipsb"))
        self.assertTrue(record["measured"])

    async def test_optional_preserves_distinct_unverified_nodes_without_entry_suffix(self):
        self.cfg.data.update(exit_verification='optional', purity_enabled=False, cloudflare_enabled=False,
                             purity_filter_enabled=False, connectivity_enabled=True)
        self.samples.side_effect = lambda worker, proxy: []
        self.trace.return_value = (None, None)
        report, proxies = await self.full_round([node(), node('JP02', 444)])
        self.assertEqual(report['exit_unverified_count'], 2)
        self.assertEqual(len(proxies), 2)
        self.assertFalse(any('8.8.8.8' in proxy['name'] for proxy in proxies))

    async def test_relaxed_trace_only_obeys_exit_dedup_switch(self):
        self.cfg.data.update(exit_verification='relaxed', purity_enabled=False, cloudflare_enabled=False,
                             purity_filter_enabled=False, connectivity_enabled=True)
        self.samples.side_effect = lambda worker, proxy: []
        self.trace.return_value = ('1.1.1.1', 'JP')
        for enabled in (False, True):
            self.cfg.data['exit_dedup_enabled'] = enabled
            report, proxies = await self.full_round([node(), node('JP02', 444)])
            self.assertEqual(report['fixed_exit_kept'], 2)
            self.assertEqual(report['exit_dedup_removed'], int(enabled))
            self.assertEqual(len(proxies), 2 - int(enabled))

    async def test_missing_regions_use_exit_without_scores(self):
        self.trace.side_effect = lambda proxy, record: (f"8.8.4.{proxy['port'] % 250}", 'JP')
        self.cfg.data.update(purity_enabled=False, cloudflare_enabled=False, cloudflare_ig_enabled=False,
                             included_countries=["JP"], purity_filter_enabled=False)
        report, proxies = await self.full_round([node("ordinary"), node("racknerd", 444),
                                                 node("静态 relay", 445), node("JP01", 446)])
        self.assertCountEqual([call.args[0]["port"] for call in self.trace.call_args_list], [443, 444, 445, 446])
        self.assertEqual(len(proxies), 4)
        self.assertTrue(any("【本轮前置-1】" in proxy["name"] and "RackNerd" in proxy["name"] for proxy in proxies))
        self.assertEqual(report["country_recovered"], 2)
        self.assertEqual(report["racknerd_kept"], 1)
        self.info.assert_not_called()
        self.cf.assert_not_called()
        self.ig.assert_not_called()

    async def test_missing_regions_require_valid_allowed_exit(self):
        self.cfg.data.update(purity_enabled=False, cloudflare_enabled=False, included_countries=["JP"])
        self.trace.side_effect = lambda proxy, record: {
            443: (None, None), 444: ("8.8.4.194", "US"), 445: ("8.8.4.195", "JP"),
        }[proxy["port"]]
        _, proxies = await self.full_round([node("unknown"), node("ordinary", 444), node("JP01", 445)])
        self.assertEqual(len(proxies), 1)
        self.assertEqual(proxies[0]["port"], 445)
        self.assertIn("🇯🇵", proxies[0]["name"])
        self.assertTrue(proxies[0]["name"].endswith(" 8.8.4.195"))

    async def test_missing_region_reuses_scoring_trace(self):
        await self.full_round([node("ordinary")])
        self.trace.assert_called_once()

    async def test_shared_subscription_names_follow_renames(self):
        self.cfg.subscriptions[0]["name"] = "订阅甲"
        self.cfg.subscriptions.append({"id": "second", "url": "https://fixture.invalid/other", "name": "订阅乙"})
        _, proxies = await self.full_round([node()])
        self.assertNotIn("source_ids", proxies[0])
        self.cfg.subscriptions[0]["name"] = "已改名"
        page = web.score_page(self.cfg, "已改名", 1, 20, "JP")
        self.assertEqual(page["items"][0]["sources"], ["已改名", "订阅乙"])
        self.assertNotIn("fixture.invalid", str(page))

    async def test_retry_success_preserves_first_failure_and_raw_response(self):
        raw = '<b>拒绝</b>\n{"ip":"203.0.113.5","token":"original"}'
        self.info.side_effect = [reply(502, text=raw), self.info.return_value]
        report, proxies = await self.full_round([node()])
        self.assertEqual(len(proxies), 1)
        self.assertEqual(report["purity_unscored_connected"], 0)
        issue, = report["purity_errors"]
        self.assertEqual((issue["exit_ip"], issue["retries"], issue["outcome"]), (self.ip, 1, "重试成功"))
        failure, = issue["failures"]
        self.assertEqual((failure["status"], failure["response"], failure["stage"]), (502, raw, "请求评分"))
        saved = json.loads((self.root / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["last_run"]["purity_errors"], [issue])
        self.assertNotIn("original", (self.root / "purity_history.json").read_text(encoding="utf-8"))

    @unittest.skip("CF/IG retired from main flow in Stage 1")
    async def test_cf_and_ig_failure_details_survive_history_fallback(self):
        await self.full_round([node()])
        self.next_day()
        self.cf.side_effect = lambda *_: reply(403, text="denied").raise_for_status()
        self.ig.side_effect = CloudflareIPMismatch("different exit")
        report = await pipeline.run_pipeline(self.cfg, pipeline.ServiceState())
        self.assertEqual(report['failed_step'], 'guard')
        self.assertEqual(report['fixed_exit_excluded'], 1)
        self.assertEqual(report["purity_errors"], [])
        cf, = report["cf_errors"]
        ig, = report["ig_errors"]
        self.assertEqual(cf["failures"][0]["response"], "denied")
        self.assertEqual(ig["reason"], "评分链路（未定位） · 出口 IP 不一致")
        for issue in (cf, ig):
            self.assertEqual((issue["outcome"], issue["exit_ip"], issue["retries"]), ("采用缓存", self.ip, 0))

    @unittest.skip("CF/IG retired from main flow in Stage 1")
    def test_distinct_cf_server_errors_cool_only_cf_across_shards(self):
        checker = MihomoChecker(self.cfg)
        self.cf.side_effect = lambda *_: reply(503, text="down").raise_for_status()
        for index in range(1, 5):
            self.trace.return_value = (f"203.0.113.{index}", "JP")
            self.info.return_value = reply(json={"ip": f"203.0.113.{index}", "fraudScore": 4})
            result = checker.check_all([node()])[dedup_key(node())]
        self.assertEqual(self.cf.call_count, 3)
        self.assertEqual(result["cf_score_cooldown"]["reason"], "评分服务全局冷却")
        self.assertEqual(self.ig.call_count, 4)
        self.assertEqual(self.info.call_count, 4)

    async def test_rate_limit_and_cooldown_reuse_expired_score_only_for_same_exit(self):
        self.cfg.data["cloudflare_enabled"] = False
        await self.full_round([node()])
        self.clock.return_value += timedelta(hours=24)
        self.info.reset_mock()
        other = "203.0.113.7"
        self.trace.side_effect = [(self.ip, "JP"), (self.ip, "JP"), (other, "JP")]
        self.info.side_effect = [reply(429, text="too many", headers={"Retry-After": "120"}),
                                 reply(json={"fraudScore": 5, "countryCode": "JP", "ip": other})]
        report, proxies = await self.full_round([node(), node("JP02", 444), node("JP03", 445)],
                                                exits=[self.ip, self.ip, other])
        self.assertEqual((len(proxies), self.info.call_count), (2, 2))
        self.assertEqual(report["fixed_exit_kept"], 3)
        self.assertEqual(report['exit_dedup_removed'], 1)
        rejected, delayed = report["purity_errors"]
        self.assertEqual(rejected["failures"][0]["retry_after"], "120")
        self.assertEqual(rejected["retries"], 0)
        self.assertEqual(delayed["failures"], [])
        self.assertEqual(delayed["reason"], "出口等待重试")
        self.assertEqual(rejected["outcome"], "采用 IPPure 过期缓存")
        self.assertEqual(delayed["outcome"], "采用 IPPure 过期缓存")
        self.assertEqual(report["purity_cache_fallback"], 2)
        self.assertEqual(report["purity_measured"], 1)
        self.assertEqual([p["name"].split()[0] for p in proxies], ["0%", "5%"])

    def test_retry_after_date_expires_and_invalid_header_has_default(self):
        checker = MihomoChecker(self.cfg)
        with patch("app.purity_diagnostics.time.time", return_value=0), \
             patch("app.purity_diagnostics.time.monotonic") as clock:
            clock.return_value = 7.5
            self.info.return_value = reply(503, headers={"Retry-After": "Thu, 01 Jan 1970 00:01:00 GMT"})
            result = checker.check_one(node(), exit_ip=self.ip)
            self.assertEqual(result["score_cooldown"]["seconds"], 60)
            clock.return_value += 60
            self.info.return_value = reply(429, headers={"Retry-After": "bad"})
            result = checker.check_one(node(), exit_ip=self.ip)
            self.assertEqual(result["score_cooldown"]["seconds"], 60)
            self.assertEqual(self.info.call_count, 2)

    def test_only_distinct_confirmed_exits_trigger_shared_temporary_cooldown(self):
        checker = MihomoChecker(self.cfg)
        self.info.return_value = reply(503)
        with patch("app.purity_diagnostics.time.monotonic") as clock:
            clock.return_value = 100
            for index, address in enumerate([None, self.ip, self.ip, "203.0.113.7"]):
                self.trace.return_value = (address, "JP")
                result = checker.check_all([node("JP", 8000 + index)])
                self.assertEqual(next(iter(result.values()))["attempts"], 2)
            self.trace.return_value = ("203.0.113.9", "JP")
            result = checker.check_all([node()])[dedup_key(node())]
            self.assertEqual(result["score_failures"][0]["global_seconds"], 30)
            self.trace.return_value = ("203.0.113.11", "JP")
            blocked = checker.check_all([node()])[dedup_key(node())]
            self.assertEqual(blocked["score_cooldown"]["seconds"], 30)
            self.assertEqual(blocked["attempts"], 0)
            clock.return_value += 30
            self.info.return_value = reply(json={"fraudScore": 8, "ip": "203.0.113.11"})
            self.assertEqual(checker.check_all([node()])[dedup_key(node())]["score"], 8)

    def test_local_error_is_not_a_scoring_server_failure(self):
        checker = MihomoChecker(self.cfg)
        with patch.object(checker, "_select", side_effect=lambda name: reply(503, text="controller").raise_for_status()):
            for index in range(4):
                result = checker.check_one(node(), exit_ip=f"203.0.113.{index}")
                self.assertEqual(result["attempts"], 2)
                self.assertEqual(result["score_failures"][0]["source"], "本地检测程序")
                self.assertEqual(result["score_failures"][0]["response"], "controller")
        self.info.assert_not_called()

    def test_success_or_window_expiry_breaks_series_of_server_errors(self):
        checker = MihomoChecker(self.cfg)
        with patch("app.purity_diagnostics.time.monotonic") as clock:
            clock.return_value = 1
            self.info.side_effect = [reply(500), reply(500), reply(json={"fraudScore": 0}),
                                     reply(503), reply(503), reply(503), reply(503)]
            for index in range(1, 8):
                if index == 6:
                    clock.return_value += 61
                result = checker.check_one(node(), attempts=1, exit_ip=f"203.0.113.{index}")
                self.assertEqual(result["attempts"], 1)
                self.assertIsNone(checker.purity_cooldown.remaining(self.ip))

    def test_does_not_infer_server_outage_from_unconfirmed_transport_errors(self):
        checker = MihomoChecker(self.cfg)
        self.info.side_effect = [httpx.ConnectError("unreachable"), httpx.ReadTimeout("timeout")] * 4
        for index in range(1, 5):
            result = checker.check_one(node(), exit_ip=f"203.0.113.{index}")
            self.assertEqual(len(result["score_failures"]), 2)
            for failure in result["score_failures"]:
                self.assertEqual(failure["source"], "评分链路（未定位）")
                self.assertIsNone(failure["status"])
                self.assertNotIn("response", failure)

    async def test_invalid_response_is_not_a_transport_failure(self):
        self.info.side_effect = [reply(text="<html>maintenance</html>"), reply(json={"ip": self.ip})]
        report, _ = await self.full_round([node()])
        issue, = report["purity_errors"]
        self.assertEqual(issue["reason"], "评分接口 · 响应不是有效 JSON")
        invalid, = issue["failures"]
        self.assertEqual(invalid["response"], "<html>maintenance</html>")
        self.assertEqual(invalid["stage"], "解析评分响应")
        self.assertEqual(invalid["status"], 200)

    def test_manual_clear_rechecks_same_day_and_filters_new_risk(self):
        self.cfg.data.update(purity_filter_enabled=True, purity_threshold=60)
        proxy = node()
        self.info.return_value = reply(json={"fraudScore": 24, "countryCode": "JP", "ip": self.ip})
        self.run_checks([proxy])
        self.info.return_value = reply(json={"fraudScore": 88, "countryCode": "JP", "ip": self.ip})
        cached = self.run_checks([proxy])
        self.assertEqual(cached[dedup_key(proxy)]["score"], 24)
        self.assertEqual(filter_by_purity(self.cfg, [proxy], cached)[0], [proxy])
        clear_score_cache(self.cfg, self.ip)
        refreshed = self.run_checks([proxy])
        self.assertEqual(refreshed[dedup_key(proxy)]["score"], 88)
        self.assertEqual(filter_by_purity(self.cfg, [proxy], refreshed)[0], [])
        self.assertEqual(self.info.call_count, 2)
        self.assertFalse(any(cache_counts(self.cfg, refreshed).values()))

    async def test_report_times_actual_checks_and_omits_cached_probes(self):
        report, _ = await self.full_round([node()])
        self.assertEqual(set(report["check_timings"]), {"direct", "connectivity", "exit", "purity"})
        self.assertIn("protocol-filter", report["step_timings"])
        self.assertIn("output-names", report["step_timings"])
        self.assertLessEqual(report["check_timings"]["direct"], report["step_timings"]["connectivity"])
        report, _ = await self.full_round([node()])
        self.assertEqual(set(report["check_timings"]), {"direct", "connectivity", "exit"})
        saved = json.loads((self.root / "state.json").read_text(encoding="utf-8"))["last_run"]
        self.assertEqual(saved["check_timings"], report["check_timings"])

    async def test_failed_check_preserves_partial_timings(self):
        self.fetch.return_value = [node()]
        self.probes.side_effect = RuntimeError("test failure")
        report = await pipeline.run_pipeline(self.cfg, pipeline.ServiceState())
        self.assertFalse(report["ok"])
        self.assertEqual(report["failed_step"], "connectivity")
        self.assertEqual(set(report["check_timings"]), {"direct", "connectivity"})
        self.assertIn("connectivity", report["step_timings"])
        self.assertNotIn("write", report["step_timings"])
        self.write.assert_not_awaited()

    async def test_same_ip_reuses_all_scores_after_restart_then_retries_and_refreshes(self):
        self.cfg.data.update(purity_filter_enabled=True, purity_threshold=5, included_countries=["JP"])
        self.ip = "8.8.4.5"
        self.trace.return_value = (self.ip, "JP")
        self.info.return_value = reply(json={"fraudScore": 0, "countryCode": "JP", "ip": self.ip})
        first, second = node("专线01"), node("专线02", 444)
        report, proxies = await self.full_round([first, second])
        self.assertEqual(report["cache_hit_nodes"], 1)
        self.assertEqual(report["cache_fallback_nodes"], 0)
        self.assertEqual(report["purity_measured"], 1)
        self.assertEqual(report["purity_unscored_connected"], 0)
        self.assertEqual(report["country_recovered"], 2)
        self.assertEqual(len(proxies), 1)
        self.assertEqual(report['exit_dedup_removed'], 1)
        self.assertTrue(all(proxy["name"].startswith("0% 🇯🇵") for proxy in proxies))
        self.trace.return_value = (self.ip, None)
        report, proxies = await self.full_round([first, second])
        self.assertEqual(report["purity_cache_hit"], 2)
        self.assertEqual(report["purity_errors"], [])
        self.assertEqual(report["purity_measured"], 0)
        self.assertEqual(report["cache_hit_nodes"], 2)
        self.assertEqual(self.probes.call_count, 2)
        self.assertEqual(self.trace.call_count, 4)
        self.info.assert_called_once()
        self.next_day()
        self.trace.return_value = (self.ip, "JP")
        report, proxies = await self.full_round([first, second])
        self.assertEqual(report["purity_cache_hit"], 2)
        self.info.assert_called_once()
        self.clock.return_value += timedelta(hours=24, seconds=-1)
        self.info.side_effect = httpx.ConnectError("offline")
        report, proxies = await self.full_round([first, second])
        self.assertEqual(report["cache_hit_nodes"], 0)
        self.assertEqual(report["cache_fallback_nodes"], 2)
        self.assertEqual(report["purity_cache_fallback"], 2)
        self.assertEqual(report["purity_measured"], 0)
        self.assertEqual(report["purity_unscored_connected"], 0)
        self.assertEqual(report["low_purity_members"], 1)
        self.assertEqual(len(proxies), 1)
        self.assertTrue(proxies[0]["name"].startswith("0% "))
        persisted = json.loads((self.root / "state.json").read_text(encoding="utf-8"))["last_run"]
        self.assertEqual(persisted["cache_fallback_nodes"], 2)
        self.info.side_effect = None
        self.info.return_value = reply(json={"fraudScore": 5, "countryCode": "JP", "ip": self.ip})
        report, proxies = await self.full_round([first])
        self.assertEqual(report["cache_fallback_nodes"], 0)
        self.assertEqual(report["purity_cache_fallback"], 0)
        self.assertTrue(proxies[0]["name"].startswith("5% "))
        report, proxies = await self.full_round([second])
        self.assertEqual(report["purity_cache_hit"], 1)
        self.assertEqual(report["cache_fallback_nodes"], 0)
        self.assertTrue(proxies[0]["name"].startswith("5% "))

    def test_different_exit_for_same_node_must_not_borrow_old_scores(self):
        proxy = node()
        self.run_checks([proxy])
        self.trace.return_value = ("203.0.113.6", "JP")
        self.info.side_effect = httpx.ConnectError("offline")
        records = self.run_checks([proxy])
        record = records[dedup_key(proxy)]
        self.assertEqual(record["exit_ip"], "203.0.113.6")
        self.assertIsNone(record.get("score"))
        self.assertEqual(cache_counts(self.cfg, records)["cache_fallback_nodes"], 0)

    def test_failed_trace_uses_actual_response_ip_not_server_ip(self):
        proxy = node()
        self.trace.return_value = (None, None)
        self.run_checks([proxy])
        self.trace.return_value = (self.ip, "JP")
        other = node("other", 777)
        records = self.run_checks([other])
        self.assertEqual(cache_counts(self.cfg, records)["cache_hit_nodes"], 1)
        self.info.assert_called_once()
        with closing(sqlite3.connect(self.database)) as connection:
            self.assertEqual(connection.execute("SELECT DISTINCT ip FROM scores").fetchall(), [(self.ip,)])

    @unittest.skip("CF/IG late confirmation retired in Stage 1")
    def test_late_exit_confirmation_restores_only_matching_address_data(self):
        self.run_checks([node()])
        self.trace.return_value = (None, None)
        self.info.side_effect = httpx.ConnectError("offline")
        other = node("日本专线", 445)
        record = self.run_checks([other])[dedup_key(other)]
        self.assertEqual(record["score_source"], "daily")
        self.assertEqual(record["score"], 0)
        self.assertEqual(record["cf_score_source"], "current")
        self.assertEqual(record["ig_score_source"], "daily")
        self.ig.assert_called_once()

    def test_all_lookups_fail_only_same_connection_can_reuse_last_scores(self):
        proxy = node()
        self.run_checks([proxy])
        self.trace.return_value = (None, None)
        self.info.side_effect = httpx.ConnectError("offline")
        other = node("JP2", 445)
        records = self.run_checks([proxy, other])
        self.assertEqual(cache_counts(self.cfg, records)["cache_fallback_nodes"], 1)
        self.assertEqual(records[dedup_key(proxy)]["score_source"], "history")
        self.assertIsNone(records[dedup_key(other)]["score"])

    def test_disabled_or_offline_nodes_never_count_as_failures_or_hits(self):
        proxy = node()
        self.run_checks([proxy])
        self.cfg.data.update(purity_enabled=False)
        records = self.run_checks([proxy])
        self.assertNotIn("ig_score", records[dedup_key(proxy)])
        self.assertFalse(any(cache_counts(self.cfg, records).values()))
        self.cfg.data.update(purity_enabled=True)
        self.probes.side_effect = None
        self.probes.return_value = {}
        records = self.run_checks([proxy])
        self.assertFalse(records[dedup_key(proxy)]["connected"])
        self.assertFalse(any(cache_counts(self.cfg, records).values()))
        for action in (self.info, self.trace):
            action.assert_called_once()
