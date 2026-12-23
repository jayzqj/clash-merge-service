import asyncio
import base64
import json
import os
import shutil
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock, call, patch

import httpx
import yaml

from app import node_links, pipeline
from app.config import Config, DEFAULTS
from app.fetcher import FetchError
from app.merge import dedup_key
from app.mihomo_yaml import dump_mihomo
from app.progress import RunProgress
from app.purity import MihomoChecker, SELECTOR_GROUP


def reality_node(short_id):
    public_key = base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")
    return dict(name="🇯🇵 JP test", type="vless", server="example.invalid", port=443, tls=True,
                uuid="00000000-0000-4000-8000-000000000001", network="tcp", servername="example.invalid",
                **{"client-fingerprint": "chrome", "reality-opts": {"public-key": public_key, "short-id": short_id}})


class ParsingTests(unittest.TestCase):
    def test_native_document_does_not_pay_for_repairs(self):
        node = reality_node("1e02")
        document = {"proxies": [node, None]}
        with patch.object(node_links, "_normalize_node_text", side_effect=AssertionError("unneeded repair")):
            for text in (json.dumps(document), "\ufeff" + yaml.safe_dump(document)):
                self.assertEqual(node_links.extract_node_source(text), ([node], 1))

    def test_repairs_after_original_yields_no_valid_nodes(self):
        text = "proxies:\\\n&#x20;&#x20;\\- {name: JP, type: direct}\\"
        with patch.object(node_links, "_normalize_node_text", wraps=node_links._normalize_node_text) as repair:
            self.assertEqual(node_links.extract_node_source(text), ([dict(name="JP", type="direct")], 0))
            repair.assert_called_once_with(text)

    def test_unchanged_text_is_not_loaded_twice(self):
        text = "trojan://fixture@example.invalid:443#one"
        with patch.object(node_links, "_load_document", wraps=node_links._load_document) as load:
            nodes, skipped = node_links.extract_node_source(text)
        self.assertEqual((nodes[0]["name"], skipped), ("one", 0))
        load.assert_called_once_with(text)

    def test_dumper_preserves_types_without_affecting_yaml_globally(self):
        for token in ("1e02", "1E04", "0e11", "2e13", "12e3", "00e1", "1234", "08", "1.2e3"):
            with self.subTest(token=token):
                source = {"proxies": [reality_node(token)], "options": [token, 443, True, 1.25, None]}
                result = dump_mihomo(source)
                self.assertRegex(result, r"""short-id: ['"]""" + token.replace(".", r"\.") + r"""['"]""")
                self.assertEqual(yaml.safe_load(result), source)
        self.assertEqual(yaml.safe_load("short-id: 1e02"), {"short-id": "1e02"})
        self.assertEqual(yaml.safe_dump({"short-id": "1e02"}), "short-id: 1e02\n")
        ordinary = {"proxies": [reality_node("abcd")]}
        self.assertEqual(dump_mihomo(ordinary), yaml.safe_dump(ordinary, allow_unicode=True, sort_keys=False))
        with self.assertRaises(yaml.representer.RepresenterError):
            dump_mihomo({"unsafe": object()})


class DetectionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.output = self.root / "output" / "published.yaml"
        self.output.parent.mkdir()
        settings = dict(DEFAULTS, mihomo_workdir=str(self.root), output_path=str(self.output),
                        purity_workers=4, notify_enabled=False, purity_enabled=False, cloudflare_enabled=False)
        self.config = Config(settings, self.root / "config.json")
        self.nodes = [dict(name=f"JP{index}", type="vless", server="example.invalid", port=1000 + index)
                      for index in range(12)]
        self.checker = MihomoChecker(self.config)

    def test_failed_start_or_process_exit_releases_all_shards_without_sampling(self):
        for failure in ("start", "exception", "exit"):
            with self.subTest(failure=failure):
                def start(worker, nodes):
                    worker.proc = Mock()
                    worker.proc.poll.return_value = None
                    if worker.worker_id == 2:
                        if failure == "start":
                            return False
                        if failure == "exception":
                            raise RuntimeError("fixture failure")
                        worker.proc.poll.return_value = 1
                    return True

                with patch.object(MihomoChecker, "start", start), patch("app.purity.stop_process") as stop, \
                     patch.object(MihomoChecker, "connection_batch") as sample:
                    reason = "fixture failure" if failure == "exception" else "worker 2"
                    with self.assertRaisesRegex(RuntimeError, reason):
                        self.checker._run_stage(self.nodes)
                sample.assert_not_called()
                self.assertEqual(stop.call_count, 4)
                self.assertFalse(self.checker.finish_requested.is_set())

    def test_ready_shards_keep_all_samples_and_user_finish_remains_separate(self):
        ready = set()
        lock = threading.Lock()

        def start(worker, nodes):
            worker.proc = Mock()
            worker.proc.poll.return_value = None
            with lock:
                ready.add(worker.worker_id)
            return True

        def probe(worker, nodes, url, timeout, group):
            self.assertEqual(ready, {0, 1, 2, 3})
            return {node["name"]: 7 for node in nodes}

        with patch.object(MihomoChecker, "start", start), patch("app.purity.stop_process") as stop, \
             patch("app.purity.STOPPING.wait", return_value=False), patch.object(MihomoChecker, "_batch_once", probe), \
             patch.object(self.checker, "_score_connected") as score:
            records = self.checker._run_stage(self.nodes)
            self.assertEqual(set(records), {dedup_key(node) for node in self.nodes})
            self.assertTrue(all(row["connectivity_samples_ms"] == [7, 7, 7] for row in records.values()))
            self.assertEqual(score.call_count, 12)
            self.assertEqual(stop.call_count, 4)
            self.checker.finish_requested.set()
            self.assertEqual(self.checker._run_stage(self.nodes), {})
            self.assertEqual(score.call_count, 12)
            self.assertEqual(stop.call_count, 8)

    def test_fallback_only_rechecks_failed_members_and_keeps_votes_separate(self):
        checker = self.checker
        checker.cfg.data.update(connectivity_rounds=3, purity_delay_screen=True, connectivity_batch_size=10)
        nodes = [{"name": name} for name in ("ok", "rescued", "failed")]
        probes = []

        def probe(node, url, timeout):
            self.assertEqual(url, "https://www.gstatic.com/generate_204")
            name = node["name"]
            probes.append(name)
            return {"rescued": [20, None, 40], "failed": [10, None, None]}[name][probes.count(name) - 1]

        with patch("app.purity.STOPPING.wait", return_value=False), \
             patch.object(checker, "_batch_once", side_effect=[
                 {"ok": 7, "failed": 8}, {"ok": 7}, {"ok": 7}]), \
             patch.object(checker, "_probe_once", side_effect=probe), \
             patch.object(checker, "confirm_http_success", return_value={"rescued", "failed"}):
            self.assertEqual(checker.connection_batch(nodes), {"ok": 7, "rescued": 30})
        self.assertCountEqual(probes, ["rescued", "failed"] * 3)
        for name, expected in (("ok", [3]), ("rescued", [0, 2]), ("failed", [1, 1])):
            targets = checker.connection_samples[name]["connectivity_targets"]
            self.assertEqual([target["successes"] for target in targets], expected)

    def test_automatic_retest_restarts_failed_nodes_and_keeps_votes_separate(self):
        self.config.data.update(purity_workers=1, connectivity_batch_size=10, connectivity_rounds=3,
                                purity_delay_screen=True, connectivity_skip_keywords=["JP4"])
        nodes = self.nodes[:5]
        progress = RunProgress()
        self.checker.progress = progress.update
        starts = []

        def start(worker, shard):
            worker.proc = Mock()
            worker.proc.poll.return_value = None
            starts.append(([p["name"] for p in shard], worker.cfg.connectivity_batch_size))
            return True

        # JP1 has one vote per target. JP2 has zero. JP3 never reaches a majority.
        fallback = {"JP1": iter([9, None, None]), "JP2": iter([None] * 3), "JP3": iter([9, None, None])}
        retest = {"JP1": iter([12, None, 20]), "JP2": iter([None] * 3 + [30, 20, 40]),
                  "JP3": iter([9, None, None] * 2)}

        def probe(worker, node, url, timeout):
            samples = fallback if worker.cfg.data["purity_delay_screen"] else retest
            return next(samples[node["name"]])

        with patch.object(MihomoChecker, "start", start), patch("app.purity.stop_process"), \
                patch("app.purity.STOPPING.wait", return_value=False), \
                patch.object(MihomoChecker, "_batch_once", side_effect=[
                    {"JP0": 8, "JP1": 9, "JP3": 9}, {"JP0": 8}, {"JP0": 8}]), \
                patch.object(MihomoChecker, "_probe_once", probe), \
                patch.object(MihomoChecker, "confirm_http_success", return_value=set(retest)), \
                patch.object(self.checker, "_score_connected") as score:
            results = self.checker.check_all(nodes)
        self.assertEqual(starts, [([p["name"] for p in nodes], 10), (["JP1", "JP2", "JP3"], 2)])
        self.assertCountEqual([call.args[1]["name"] for call in score.call_args_list], ["JP0", "JP1", "JP2", "JP4"])
        passed, zero, failed = [results[dedup_key(p)] for p in nodes[1:4]]
        self.assertEqual((passed["delay_ms"], zero["delay_ms"]), (16, 30))
        self.assertEqual([t["successes"] for t in passed["connectivity_targets"]], [1, 1, 2])
        self.assertEqual([t.get("retest", False) for t in zero["connectivity_targets"]], [False, False, True, True])
        self.assertEqual([t["successes"] for t in failed["connectivity_targets"]], [1, 1, 1, 1])
        self.assertFalse(failed["connected"])
        self.assertEqual((failed["connectivity_successes"], failed["connectivity_attempts"]), (1, 3))
        self.assertEqual(self.checker.summary["connectivity_retested"], 3)
        self.assertEqual(self.checker.summary["connectivity_recovered"], 2)
        self.assertEqual(progress.completed_nodes, len(nodes))
        self.assertEqual(progress.total, progress.done)
        self.assertEqual(progress.samples, 36)

    def test_backend_retests_once_on_last_front_after_failover(self):
        self.config.data.update(purity_workers=1, connectivity_rounds=3, purity_delay_screen=True)
        front, backup = self.nodes[:2]
        backend = dict(self.nodes[2], type="http")
        starts = []

        def start(worker, shard):
            worker.proc = Mock()
            worker.proc.poll.return_value = None
            starts.append((worker.check_front, worker.cfg.data["purity_delay_screen"]))
            return True

        progress = RunProgress()
        self.checker.progress = progress.update
        with patch.object(MihomoChecker, "start", start), patch("app.purity.stop_process"), \
                patch("app.purity.STOPPING.wait", return_value=False), \
                patch.object(MihomoChecker, "_batch_once", side_effect=[{"JP0": 9, "JP1": 20}] * 3 + [{}] * 12), \
                patch.object(MihomoChecker, "_probe_once", return_value=30), \
                patch.object(MihomoChecker, "confirm_http_success", return_value={"JP2"}), \
                patch.object(self.checker, "_score_connected"):
            results = self.checker.check_all([front, backup, backend])
        self.assertEqual(starts, [(None, True), (front, True), (backup, True), (backup, False)])
        self.assertEqual(results[dedup_key(backend)]["front_key"], dedup_key(backup))
        self.assertTrue(results[dedup_key(backend)]["connected"])
        self.assertEqual(self.checker.summary["connectivity_recovered"], 1)
        self.assertEqual(progress.completed_nodes, 3)
        self.assertEqual(progress.done, progress.total)

    def test_early_finish_excludes_pending_retests_and_keeps_completed_nodes(self):
        self.config.data.update(purity_workers=1, connectivity_rounds=3, purity_delay_screen=True)
        passed, pending = self.nodes[:2]
        progress = RunProgress()
        self.checker.progress = progress.update
        self.checker.finish_requested = progress.finish_requested

        def start(worker, shard):
            worker.proc = Mock()
            worker.proc.poll.return_value = None
            if not worker.cfg.data["purity_delay_screen"]:
                self.assertEqual(shard, [pending])
                self.assertTrue(progress.request_finish(progress.run_id))
            return True

        with patch.object(MihomoChecker, "start", start), patch("app.purity.stop_process"), \
                patch("app.purity.STOPPING.wait", return_value=False), \
                patch.object(MihomoChecker, "_batch_once", return_value={"JP0": 7}), \
                patch.object(MihomoChecker, "_probe_once", return_value=None), \
                patch.object(self.checker, "_score_connected"):
            results = self.checker.check_all([passed, pending])
        self.assertEqual(set(results), {dedup_key(passed)})
        self.assertEqual(progress.completed_nodes, 1)
        self.assertEqual(self.checker.summary["connectivity_retested"], 0)

    def test_failed_stage_does_not_replace_publication(self):
        self.output.write_bytes(b"previous")
        self.config.data.update(subscriptions=[{"id": "fixture", "url": "https://example.invalid/sub"}],
                                included_countries=["JP"], excluded_protocols=[])
        rules = "[custom]\ncustom_proxy_group=all`select`.*\nruleset=all,[]FINAL\n"
        with self.assertLogs("app.pipeline", level="ERROR"), \
             patch.object(pipeline, "fetch_subscription", AsyncMock(return_value=self.nodes)), \
             patch.object(pipeline, "fetch_text_cached", AsyncMock(return_value=(rules, False))), \
             patch.object(MihomoChecker, "start", return_value=False), \
             patch.object(pipeline, "_write_output") as write:
            report = asyncio.run(pipeline.run_pipeline(self.config, pipeline.ServiceState(), manual=True))
        self.assertFalse(report["ok"])
        self.assertEqual(report["failed_step"], "connectivity")
        self.assertFalse(report.get("early_finish"))
        write.assert_not_called()
        self.assertEqual(self.output.read_bytes(), b"previous")

    def test_runtime_failure_cancels_siblings_without_affecting_next_stage(self):
        self.config.data["purity_workers"] = 2
        scoring = threading.Event()
        cancelled = threading.Event()
        abort = threading.Barrier.abort

        def start(worker, nodes):
            worker.proc = Mock()
            worker.proc.poll.return_value = None
            return True

        def signal_failure(barrier):
            abort(barrier)
            cancelled.set()

        def score(worker, node, record):
            if worker.worker_id == 0:
                self.assertTrue(scoring.wait(5))
                worker.proc.poll.return_value = 1
            else:
                scoring.set()
                self.assertTrue(cancelled.wait(5))

        with patch.object(MihomoChecker, "start", start), patch("app.purity.stop_process") as stop, \
             patch.object(threading.Barrier, "abort", signal_failure), \
             patch.object(MihomoChecker, "connection_batch", side_effect=lambda nodes: {
                 node["name"]: 10 for node in nodes}), \
             patch.object(self.checker, "_score_connected", side_effect=score) as measured:
            with self.assertRaisesRegex(RuntimeError, "中途退出"):
                self.checker._run_stage(self.nodes)
            self.assertEqual(measured.call_count, 2)
            self.assertEqual(stop.call_count, 2)
            self.assertFalse(self.checker.finish_requested.is_set())
            measured.side_effect = None
            records = self.checker._run_stage(self.nodes)
            self.assertEqual(len(records), len(self.nodes))
            self.assertTrue(all(row["connected"] for row in records.values()))

    def test_selection_reuses_only_the_current_controllers_client(self):
        other = MihomoChecker(self.config, worker_id=1)
        first, second, restarted = Mock(), Mock(), Mock()
        with patch("app.purity.httpx.Client", side_effect=[first, second, restarted]) as clients:
            self.checker._select("first")
            self.checker._select("second")
            other._select("other")
            self.assertEqual(clients.call_count, 2)
            for index, worker in enumerate([self.checker, other]):
                self.assertEqual(clients.call_args_list[index], call(
                    headers={"Authorization": f"Bearer {worker.controller_secret}"}, trust_env=False))
            self.assertEqual(first.put.call_args_list, [
                call(self.checker._controller(f"/proxies/{SELECTOR_GROUP}"), json={"name": name}, timeout=10)
                for name in ("first", "second")])
            second.put.assert_called_once_with(other._controller(f"/proxies/{SELECTOR_GROUP}"),
                                               json={"name": "other"}, timeout=10)
            self.checker.stop()
            first.close.assert_called_once()
            second.close.assert_not_called()
            self.checker._select("restart")
            self.checker.stop()
            other.stop()
            second.close.assert_called_once()
            restarted.close.assert_called_once()

    def test_controller_error_closes_pool_and_stops_process(self):
        def start(worker, nodes):
            worker.proc = Mock()
            worker.proc.poll.return_value = None
            return True

        def score(worker, node, record):
            worker._select(node["name"])

        with patch.object(MihomoChecker, "start", start), patch("app.purity.stop_process") as stop, \
             patch.object(MihomoChecker, "connection_batch", return_value={"JP0": 7}), \
             patch.object(self.checker, "_score_connected", side_effect=score), \
             patch("app.purity.httpx.Client") as clients:
            client = clients.return_value
            client.put.return_value = httpx.Response(403, request=httpx.Request("PUT", "http://localhost/"))
            with self.assertRaises(httpx.HTTPStatusError):
                self.checker._run_stage(self.nodes[:1])
            client.close.assert_called_once()
            stop.assert_called_once()

    def test_real_kernel_config_selection_and_atomic_publication(self):
        binary = os.environ.get("MIHOMO_BIN") or shutil.which("mihomo") or "vendor/clash-merge-mihomo.exe"
        if not Path(binary).is_file():
            self.skipTest("Set MIHOMO_BIN to run the real core checks")
        with socket.socket() as mixed, socket.socket() as control:
            mixed.bind(("127.0.0.1", 0))
            control.bind(("127.0.0.1", 0))
            self.config.data.update(mihomo_bin=str(Path(binary).resolve()), mihomo_mixed_port=mixed.getsockname()[1],
                                    mihomo_controller_port=control.getsockname()[1])
        checker = MihomoChecker(self.config)
        nodes = [reality_node("1e02"), dict(name="🇯🇵 JP local", type="direct")]
        try:
            self.assertTrue(checker.start(nodes))
            headers = {"Authorization": f"Bearer {checker.controller_secret}"}
            with httpx.Client(headers=headers, trust_env=False) as verifier:
                for node in nodes * 3:
                    checker._select(node["name"])
                    response = verifier.get(checker._controller(f"/proxies/{SELECTOR_GROUP}"))
                    self.assertEqual(response.json()["now"], node["name"])
        finally:
            checker.stop()
        asyncio.run(pipeline._write_output(self.config, {"proxies": nodes}))
        published = self.output.read_bytes()
        self.assertEqual(yaml.safe_load(published)["proxies"], nodes)
        with self.assertRaisesRegex(FetchError, "invalid REALITY short ID"):
            asyncio.run(pipeline._write_output(self.config, {"proxies": [reality_node("abc")]}))
        self.assertEqual(self.output.read_bytes(), published)
