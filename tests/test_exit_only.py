import asyncio
import copy
import tempfile
import threading
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, Mock, patch

from fastapi.testclient import TestClient

from app import pipeline, review, web
from app.config import Config, DEFAULTS
from app.fixed_exit import CN_SITES, CHANGED, DYNAMIC, UNKNOWN, ExitHistory, best_per_exit, sample_exit
from app.merge import dedup_key
from app.notify import success_text
from app.progress import RunProgress
from app.purity import ExitLane, MihomoChecker
from app.purity_history import filter_by_purity


def node(index, protocol="ss"):
    return dict(name=f"JP {index}", type=protocol, server=f"node{index}.invalid", port=1000 + index,
                cipher="aes-128-gcm", password="fixture")


def stable(address):
    return [[address] * 3 for _ in range(2)]


class ExitOnlyTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.output = self.root / "output" / "out.yaml"
        self.output.parent.mkdir()
        settings = dict(DEFAULTS, connectivity_enabled=False, notify_enabled=False, purity_enabled=False,
                        cloudflare_enabled=False, execution_start="00:00", execution_end="23:59",
                        output_path=str(self.output), mihomo_workdir=str(self.root),
                        subscriptions=[{"id": "fixture", "url": "https://example.invalid/source"}])
        self.cfg = Config(settings, self.root / "config.json")
        self.checker = MihomoChecker(self.cfg)
        self.checker.exit_history = ExitHistory(self.cfg)

        def start(worker, proxies):
            worker.proc = Mock()
            worker.proc.poll.return_value = None
            return True

        self.start = stack.enter_context(patch.object(MihomoChecker, "start", autospec=True, side_effect=start))
        stack.enter_context(patch.object(MihomoChecker, "stop"))
        self.probe = stack.enter_context(patch.object(MihomoChecker, "connection_batch",
                                                     side_effect=AssertionError("unexpected delay request")))
        self.samples = stack.enter_context(patch("app.purity.sample_exit", return_value=stable("1.1.1.1")))
        self.score_impl = MihomoChecker._score_connected
        self.score = stack.enter_context(patch.object(MihomoChecker, "_score_connected", autospec=True))
        self.fetch = stack.enter_context(patch.object(pipeline, "fetch_subscription", AsyncMock()))
        rules = "[custom]\ncustom_proxy_group=Test`select`.*\nruleset=Test,[]FINAL\n"
        stack.enter_context(patch.object(pipeline, "fetch_text_cached", AsyncMock(return_value=(rules, False))))
        self.write = stack.enter_context(patch.object(pipeline, "_write_output", AsyncMock()))

    def run_pipeline(self, proxies):
        self.fetch.return_value = copy.deepcopy(proxies)
        return asyncio.run(pipeline.run_pipeline(self.cfg, pipeline.ServiceState(), manual=True))

    def test_cancel_interrupts_worker_and_preserves_previous_run(self):
        previous = {"ok": True, "proxies_out": 42}
        state = pipeline.ServiceState(last_run=previous)
        self.fetch.return_value = [node(1)]
        started = threading.Event()
        interrupted = threading.Event()

        def sample(channel, proxy):
            channel.proc.terminate.side_effect = interrupted.set
            started.set()
            interrupted.wait(5)
            return stable("1.1.1.1")

        self.samples.side_effect = sample

        async def exercise():
            task = asyncio.create_task(pipeline.run_pipeline(self.cfg, state, manual=True))
            self.assertTrue(await asyncio.to_thread(started.wait, 5))
            run_id = state.progress.run_id
            with patch.object(web, "STATE", state):
                with self.assertRaises(web.HTTPException) as stale:
                    await web.api_cancel_run(run_id + "old")
                self.assertEqual(stale.exception.status_code, 409)
                self.assertTrue(state.progress.snapshot()["can_cancel"])
                await web.api_cancel_run(run_id)
                self.assertTrue(interrupted.is_set())
                self.assertFalse(state.progress.snapshot()["can_finish"])
                with self.assertRaises(web.HTTPException):
                    await web.api_cancel_run(run_id)
            self.assertTrue((await task)["cancelled"])

        asyncio.run(exercise())
        self.score.assert_not_called()
        self.write.assert_not_called()
        self.assertIs(state.last_run, previous)
        self.assertFalse(state.running)
        self.assertFalse(state.lock.locked())
        self.assertTrue(state.next_run)

    def test_cancel_during_fetch_leaves_scheduler_task_alive(self):
        state = pipeline.ServiceState()

        async def fetch(*args, **kwargs):
            self.assertTrue(state.progress.request_cancel(state.progress.run_id))
            await asyncio.sleep(5)

        self.fetch.side_effect = fetch

        async def exercise():
            result = await pipeline.run_pipeline(self.cfg, state, manual=True)
            self.assertTrue(result["cancelled"])
            self.assertFalse(state.running)
            self.assertFalse(state.progress.snapshot()["can_cancel"])

        asyncio.run(asyncio.wait_for(exercise(), 2))
        self.start.assert_not_called()
        self.write.assert_not_called()

    def test_default_and_strict_saved_switch(self):
        self.assertTrue(Config.load(self.cfg.path).connectivity_enabled)
        self.cfg.data.pop("connectivity_enabled")
        self.assertTrue(self.cfg.connectivity_enabled)
        self.cfg.data["connectivity_enabled"] = "false"
        self.assertTrue(any("connectivity_enabled" in error for error in self.cfg.validate()))
        self.cfg.data["connectivity_enabled"] = True
        client = TestClient(web.app)
        self.addCleanup(client.close)
        client.headers["X-Requested-With"] = "XMLHttpRequest"
        client.auth = (web.ADMIN_USER, "test")
        with patch.object(web, "CFG", self.cfg), patch.object(web, "STATE", pipeline.ServiceState()), \
             patch.object(web, "_admin_password", "test"), patch.object(web, "_start_run") as trigger:
            for policy in ('fixed', 'any', 'subnet', 'off'):
                response = client.put('/api/config', json={'exit_policy': policy, 'run_now': False})
                self.assertEqual(response.status_code, 400 if policy == 'off' else 200)
                if policy != 'off':
                    self.assertEqual(client.get('/api/config?summary=true').json()['exit_policy'], policy)
            for value in (0, "false"):
                response = client.put("/api/config", json={"connectivity_enabled": value, "run_now": False})
                self.assertEqual(response.status_code, 400)
            for value in (False, True):
                response = client.put("/api/config", json={"connectivity_enabled": value, "run_now": False})
                self.assertEqual(response.status_code, 200)
                self.assertIs(Config.load(self.cfg.path).connectivity_enabled, value)
                self.assertIs(client.get("/api/config?summary=true").json()["connectivity_enabled"], value)
            trigger.assert_not_called()

    def test_early_exit_conflicts_and_insufficient_samples_do_not_score(self):
        nodes = [node(index) for index in range(5)]
        history = self.checker.exit_history
        history.entries[history.identity(nodes[0])] = "changed"
        history.entries[history.identity(nodes[1])] = "8.8.8.8"
        self.samples.side_effect = [stable("1.1.1.1"), [["1.1.1.1", "8.8.8.8", None]],
                                    [[None] * 3], stable("1.1.1.1")]
        progress = RunProgress(rounds=0)
        self.checker.progress = progress.update
        records = self.checker.check_all(nodes)
        self.assertEqual(self.start.call_args.args[1], nodes[1:])
        self.assertEqual(self.samples.call_count, 4)
        self.score.assert_called_once()
        self.assertEqual([records[dedup_key(proxy)].get("exit_rejection") for proxy in nodes],
                         [CHANGED, CHANGED, DYNAMIC, UNKNOWN, None])
        self.assertEqual([records[dedup_key(proxy)]["connected"] for proxy in nodes], [False] * 4 + [True])
        self.assertEqual(self.checker.summary["exit_history_skipped"], 1)
        self.assertEqual(self.checker.summary["exit_precheck_rejected"], 3)
        self.assertEqual(self.checker.summary["exit_early_conflicts"], 1)
        self.assertEqual(self.checker.summary["connectivity_batches"], 0)
        self.assertEqual(self.checker.summary["connectivity_rounds"], 0)
        self.assertEqual(progress.completed_nodes, len(nodes))
        self.assertEqual(progress.total, progress.done)
        self.assertIsNone(progress.snapshot()["connectivity_samples"])
        self.assertTrue(ExitHistory(self.cfg).known_dynamic(nodes[2]))
        self.assertFalse(ExitHistory(self.cfg).known_dynamic(nodes[3]))

    def test_all_misses_try_backups_without_repeating_failed_sites(self):
        worker = Mock()
        session = worker._score_session.return_value
        session.__enter__ = Mock(return_value=session)
        session.__exit__ = Mock(return_value=False)
        session.get.return_value.status_code = 503
        for mode in (True, False):
            worker.exit_only = mode
            session.get.reset_mock()
            self.assertFalse(any(ip for row in sample_exit(worker, node(1)) for ip in row))
            self.assertEqual(session.get.call_count, 8)

    def test_mainland_recovery_report(self):
        def sample(worker, proxy):
            worker.exit_site_stats = {url: {'有效': 2} for url in CN_SITES}
            return [[None] * 3 + ['1.1.1.1'] * 2] * 2

        self.samples.side_effect = sample
        report = self.run_pipeline([dict(node(1), name='中国 - 深圳')])
        self.assertTrue(report['ok'], report.get('error'))
        self.assertEqual(report['cn_exit_attempted'], 1)
        self.assertEqual(report['cn_exit_recovered'], 1)
        self.assertEqual(report['exit_site_stats'][CN_SITES[0]], {'有效': 2})

    def test_ipv6_only_exit_can_be_published(self):
        self.samples.return_value = stable('2606:4700:4700::1111')
        report = self.run_pipeline([node(1)])
        self.assertTrue(report['ok'], report.get('error'))
        self.assertEqual(report['ipv6_named'], 1)

    def test_review_snapshot_tracks_initial_and_late_rejections(self):
        self.cfg.data['excluded_protocols'] = ['vmess']
        self.cfg.data['included_countries'] = ['JP']
        self.samples.side_effect = [stable('1.1.1.1'), stable('1.1.1.1'), [[None] * 3] * 2]
        report = self.run_pipeline([dict(node(0), name='美国'), node(1), node(1), node(2),
                                    node(3), node(4, 'vmess')])
        self.assertTrue(report['ok'], report.get('error'))
        rows = review.load(self.cfg, report['review_id'])
        self.assertEqual(len(rows), sum(map(len, report['rejections'].values())))
        self.assertEqual({row['reason'] for row in rows}, {'地区初筛', '配置重复', '协议过滤', UNKNOWN, '同出口同协议重复'})
        for row in rows:
            self.assertTrue(row['label'].startswith(row['proxy']['name']))
            self.assertEqual(row['proxy']['password'], 'fixture')

    def test_listener_must_accept_the_lane_credentials_before_sampling(self):
        lane = ExitLane(self.checker, 12345)
        with patch("app.purity.socket.create_connection") as connection:
            probe = connection.return_value.__enter__.return_value
            stream = probe.makefile.return_value.__enter__.return_value
            stream.read.side_effect = [b"\x05\x02", b"\x01\x01"]
            with self.assertRaisesRegex(RuntimeError, "身份验证失败"):
                lane.check_listener()
            self.assertEqual(probe.sendall.call_count, 2)
            stream.read.side_effect = [b"\x05\x00"]
            with self.assertRaisesRegex(RuntimeError, "未启用身份验证"):
                lane.check_listener()

    def test_controller_can_be_ready_before_main_port_and_exit_lanes(self):
        self.checker.proc = Mock()
        self.checker.proc.poll.return_value = None
        listener = MagicMock()
        listener.__enter__.return_value.makefile.return_value.__enter__.return_value.read.return_value = b"\x05\x00"
        lane = Mock()
        lane.check_listener.side_effect = [ConnectionRefusedError(), None]
        self.checker.exit_lanes = [lane]
        with patch("app.purity.socket.create_connection", side_effect=[ConnectionRefusedError(), listener, listener]), \
             patch("app.purity.STOPPING.wait", return_value=False) as pause:
            self.checker._wait_for_exit_listeners()
            self.assertEqual(pause.call_count, 2)
            self.assertEqual(lane.check_listener.call_count, 2)
            lane.check_listener.side_effect = RuntimeError("身份验证失败")
            with patch("app.purity.socket.create_connection", return_value=listener), \
                 self.assertRaisesRegex(RuntimeError, "身份验证失败"):
                self.checker._wait_for_exit_listeners()
            self.assertEqual(pause.call_count, 2)

    def test_unavailable_single_node_listener_stops_at_deadline(self):
        self.checker.proc = Mock()
        self.checker.proc.poll.return_value = None
        with patch("app.purity.socket.create_connection", side_effect=ConnectionRefusedError()), \
             patch("app.purity.time.monotonic", side_effect=[0.0, 4.0]), \
             self.assertRaisesRegex(RuntimeError, "出口复核入口未就绪"):
            self.checker._wait_for_exit_listeners()
        self.samples.assert_not_called()

    def test_both_modes_stop_on_trace_conflict_and_share_a_retried_score(self):
        self.cfg.data.update(purity_enabled=True, purity_filter_enabled=True, purity_threshold=15)
        self.score.side_effect = self.score_impl
        self.probe.side_effect = lambda proxies: {item["name"]: 5 for item in proxies}
        for offset, enabled, address in ((0, True, "1.1.1.1"), (3, False, "8.8.8.8")):
            self.cfg.data["connectivity_enabled"] = enabled
            self.samples.return_value = stable(address)
            missing = Mock(status_code=200, headers={}, text="{}")
            success = Mock(status_code=200, headers={})
            missing.json.return_value = {"ip": address}
            success.json.return_value = {"ip": address, "countryCode": "JP", "fraudScore": 7}
            probes = [(address, "JP"), (address, "JP"), ("9.9.9.9", "JP")]
            with self.subTest(enabled=enabled), patch.object(MihomoChecker, "_select"), \
                 patch.object(MihomoChecker, "_exit_trace", side_effect=probes), \
                 patch.object(MihomoChecker, "_info_once", side_effect=[missing, success]) as info:
                report = self.run_pipeline([node(offset + index) for index in range(3)])
                self.assertTrue(report["ok"], report.get("error"))
                self.assertEqual(info.call_count, 2)
                self.assertEqual(report["exit_precheck_rejected"], 1)
                self.assertEqual(len(report["rejections"][DYNAMIC]), 1)
                self.assertEqual(report["purity_measured"], 1)
                self.assertEqual(report["purity_cache_hit"], 1)
                self.assertEqual(report["purity_filter_kept"], 2)
                self.assertEqual(report["exit_dedup_removed"], 1)
                self.assertEqual(report["proxies_out"], 1)

    def test_purity_filter_preserves_an_eligible_duplicate_in_both_modes(self):
        self.cfg.data.update(purity_enabled=True, purity_filter_enabled=True, purity_threshold=15)
        self.probe.side_effect = lambda proxies: {item["name"]: item["port"] for item in proxies}

        def score(owner, worker, proxy, record):
            record.update(measured=True, score=90 if proxy["port"] == 1001 else 10)

        self.score.side_effect = score
        for enabled in (True, False):
            self.cfg.data["connectivity_enabled"] = enabled
            self.samples.side_effect = [stable("1.1.1.1"), [["1.1.1.1", "1.1.1.1", None]] * 2]
            report = self.run_pipeline([node(1), node(2)])
            self.assertTrue(report["ok"], report.get("error"))
            self.assertEqual(report["purity_filter_excluded"], 1)
            self.assertEqual(report["proxies_out"], 1)
            self.assertEqual(self.write.await_args.args[1]["proxies"][0]["port"], 1002)

    def test_actual_score_address_remains_part_of_final_verification(self):
        def score(owner, worker, proxy, record):
            record.update(exit_ip="8.8.8.8", measured=True, score=8)

        self.score.side_effect = score
        record = self.checker.check_all([node(1)])[dedup_key(node(1))]
        self.assertFalse(record["connected"])
        self.assertEqual(record["exit_rejection"], DYNAMIC)
        self.assertTrue(ExitHistory(self.cfg).known_dynamic(node(1)))

    def test_only_keyword_exempts_purity_and_no_fake_connectivity_votes(self):
        self.cfg.data.update(purity_enabled=True, purity_threshold=15, purity_filter_enabled=True)
        regular, exempt = node(1), dict(node(2), name="JP RackNerd")
        self.samples.side_effect = [stable("1.1.1.1"), stable("8.8.8.8")]
        records = self.checker.check_all([regular, exempt])
        self.assertEqual(filter_by_purity(self.cfg, [regular, exempt], records)[0], [exempt])
        for record in records.values():
            self.assertTrue(record["fixed_exit"])
            self.assertNotIn("connectivity_attempts", record)
            self.assertNotIn("delay_ms", record)
        self.assertNotIn("connectivity_skipped", records[dedup_key(regular)])
        self.assertTrue(records[dedup_key(exempt)]["connectivity_skipped"])

    def test_exit_quality_uses_responses_then_elapsed_time_and_stable_ties(self):
        from app.merge import config_id
        nodes = [node(index) for index in range(4)]
        records = {dedup_key(proxy): dict(exit_only=True, exit_ip="1.1.1.1", exit_successes=count,
                                          exit_elapsed_ms=elapsed)
                   for proxy, (count, elapsed) in zip(nodes, [(4, 5), (6, 30), (6, 20), (6, 20)])}
        expected = min((nodes[2], nodes[3]), key=config_id)
        self.assertEqual(best_per_exit(nodes, records, []), [expected])
        self.assertEqual(best_per_exit(list(reversed(nodes)), records, []), [expected])

    def test_backend_retries_insufficient_evidence_and_pins_only_verified_front(self):
        first, second, backend = dict(node(1), name="JP RackNerd"), node(2), node(3, "http")
        self.samples.side_effect = [stable("1.1.1.1"), stable("8.8.8.8"), [], stable("9.9.9.9")]
        progress = RunProgress(rounds=0)
        self.checker.progress = progress.update
        record = self.checker.check_all([first, second, backend])[dedup_key(backend)]
        self.assertEqual(record["front_key"], dedup_key(second))
        self.assertTrue(record["fixed_exit"])
        self.assertEqual(record["exit_ip"], "9.9.9.9")
        self.assertEqual(self.checker.summary["backend_attempts"], 2)
        self.assertEqual(progress.completed_nodes, 3)
        self.assertEqual(progress.total, progress.done)
        self.assertEqual(self.score.call_count, 3)

    def test_backend_conflict_never_borrows_success_from_another_front(self):
        nodes = [node(1), node(2), node(3, "http")]
        self.samples.side_effect = [stable("1.1.1.1"), stable("8.8.8.8"), [["1.1.1.1", "8.8.8.8", None]]]
        record = self.checker.check_all(nodes)[dedup_key(nodes[-1])]
        self.assertFalse(record["connected"])
        self.assertEqual(record["exit_rejection"], DYNAMIC)
        self.assertEqual(self.checker.summary["backend_attempts"], 1)

    def test_shards_advance_fronts_independently_without_racing_same_backend(self):
        self.cfg.data["purity_workers"] = 2
        fronts = [node(index) for index in (1, 2, 3)]
        backends = [node(index, "http") for index in (4, 5)]
        attempts = {proxy["name"]: [] for proxy in backends}
        advanced = threading.Event()

        def sample(channel, proxy):
            front = channel.check_front
            attempts[proxy["name"]].append(front["name"])
            if front == fronts[0]:
                return []
            if proxy == backends[0]:
                if front == fronts[1]:
                    return []
                advanced.set()
            else:
                self.assertTrue(advanced.wait(5))
            return stable("8.8.8.8")

        self.samples.side_effect = sample
        results, pending, count, depth = self.checker._check_backends(backends, fronts, 1)
        self.assertEqual((pending, count, depth), ([], 5, 3))
        for proxy, position in zip(backends, [2, 1]):
            self.assertEqual(attempts[proxy["name"]], [front["name"] for front in fronts[:position + 1]])
            self.assertEqual(results[dedup_key(proxy)]["front_key"], dedup_key(fronts[position]))

    def test_fallback_start_failure_aborts_waiting_shards(self):
        self.cfg.data["purity_workers"] = 2
        fronts = [node(index) for index in (1, 2, 3)]
        backends = [node(index, "http") for index in (4, 5)]
        self.samples.return_value = []
        original = self.start.side_effect

        def start(worker, proxies):
            if worker.check_front == fronts[1] and worker.worker_id == 1:
                return False
            return original(worker, proxies)

        self.start.side_effect = start
        with self.assertRaisesRegex(RuntimeError, "worker 1"):
            self.checker._check_backends(backends, fronts, 1)
        self.assertEqual(self.samples.call_count, 2)

    def test_history_skips_entire_kernel_and_protects_existing_file(self):
        self.output.write_bytes(b"previous")
        history = self.checker.exit_history
        history.entries[history.identity(node(1))] = "changed"
        history.save()
        with self.assertLogs("app.pipeline", level="ERROR"):
            report = self.run_pipeline([node(1)])
        self.assertFalse(report["ok"])
        self.assertEqual(report["exit_history_skipped"], 1)
        self.start.assert_not_called()
        self.write.assert_not_called()
        self.assertEqual(self.output.read_bytes(), b"previous")

    def test_no_front_cannot_publish_an_unverified_backend(self):
        self.output.write_bytes(b"previous")
        with self.assertLogs("app.pipeline", level="ERROR"):
            report = self.run_pipeline([node(1, "http")])
        self.assertFalse(report["ok"])
        self.assertEqual(report["fixed_exit_excluded"], 1)
        self.assertEqual(report["backend_attempts"], 0)
        self.assertIn("前置", report["rejections"][UNKNOWN][0])
        self.write.assert_not_called()

    def test_rotation_without_connectivity_still_requires_both_rounds(self):
        first = ['8.8.8.8', '8.8.8.9', None]
        for policy, address in [('subnet', '8.8.8.10'), ('any', '1.1.1.1')]:
            self.cfg.data['exit_policy'] = policy
            self.samples.side_effect = [[first, [address] * 3], [first]]
            report = self.run_pipeline([node(1), node(2)])
            self.assertTrue(report['ok'], report.get('error'))
            self.assertEqual(report['proxies_out'], 1)
            self.assertEqual(len(report['rejections'][UNKNOWN]), 1)

    def test_real_pipeline_counts_do_not_duplicate_or_reset_availability(self):
        availability = self.root / "availability.json"
        availability.write_text('{"before": {}}', encoding="utf-8")
        history = self.checker.exit_history
        history.entries[history.identity(node(1))] = "changed"
        history.save()
        self.samples.side_effect = [[], stable("1.1.1.1")]
        report = self.run_pipeline([node(1), node(2), node(3)])
        self.assertTrue(report["ok"], report.get("error"))
        self.assertEqual(report["exit_history_kept"], 2)
        self.assertEqual(report["fixed_exit_kept"], 1)
        self.assertEqual(report["fixed_exit_excluded"], 1)
        self.assertEqual(report["proxies_out"], 1)
        self.assertNotIn("connectivity_passed", report)
        self.assertNotIn("连通性失败", report["rejections"])
        self.assertEqual(report["connectivity_samples"], [])
        self.assertEqual(availability.read_text(encoding="utf-8"), '{"before": {}}')
        self.assertIn("仅用出口验证", success_text(report))
        self.assertEqual(sum(map(len, report["rejections"].values())), 2)

    def test_enabled_mode_skips_known_dynamic_and_checks_eligible_nodes(self):
        self.cfg.data["connectivity_enabled"] = True
        history = self.checker.exit_history
        history.entries[history.identity(node(1))] = "changed"
        history.save()
        self.probe.side_effect = lambda proxies: {item["name"]: 5 for item in proxies}
        self.samples.side_effect = [[["1.1.1.1", "8.8.8.8", None]], stable("1.1.1.1")]
        report = self.run_pipeline([node(1), node(2), node(3)])
        self.assertTrue(report["ok"], report.get("error"))
        self.assertEqual(report["connectivity_total"], 2)
        self.assertEqual(report["exit_history_kept"], 2)
        self.assertEqual(report["fixed_exit_kept"], 1)
        self.assertEqual(report["exit_precheck_rejected"], 1)
        self.assertEqual(len(self.probe.call_args.args[0]), 2)
        self.score.assert_called_once()

    def test_parallel_exit_channels_are_exclusive_and_scoring_is_serial(self):
        channels = [object(), object()]
        active = set()
        barrier = threading.Barrier(2, timeout=5)
        scoring = threading.Lock()

        def sample(channel, proxy):
            self.assertNotIn(channel, active)
            active.add(channel)
            barrier.wait()
            active.remove(channel)
            return stable(f"8.8.8.{proxy['port'] - 1000}")

        def score(owner, worker, proxy, record):
            self.assertTrue(scoring.acquire(blocking=False))
            scoring.release()

        self.samples.side_effect = sample
        self.score.side_effect = score
        self.checker.exit_lanes = channels
        self.checker.proc = Mock()
        self.checker.proc.poll.return_value = None
        records = self.checker._check_by_exit(self.checker, [node(index) for index in range(1, 5)], None)
        self.assertEqual(len(records), 4)
        self.assertEqual(self.score.call_count, 4)

    def test_finish_only_returns_completed_nodes(self):
        def finish(channel, proxy):
            self.checker.finish_requested.set()
            return stable("1.1.1.1")

        self.samples.side_effect = finish
        records = self.checker.check_all([node(1), node(2)])
        self.assertEqual(set(records), {dedup_key(node(1))})
        self.assertTrue(records[dedup_key(node(1))]["fixed_exit"])
