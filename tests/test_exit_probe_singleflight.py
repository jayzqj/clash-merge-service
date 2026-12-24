"""Wave 2 Phase 03 tests: ExitProbeCoordinator Single-Flight, exact-IP isolation, and 429 cooldown."""
from __future__ import annotations

import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from app.attribute_store import ExitAttributeStore
from app.exit_probe import ExitProbeCoordinator
from app.ippure_parser import parse_ippure_dual
from app.purity_diagnostics import PurityCooldown
from app.score_cache import ScoreCache


class ExitProbeSingleFlightTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.score_cache = ScoreCache(self.dir)
        self.attr_store = ExitAttributeStore(self.dir)
        self.addCleanup(self.score_cache.close)
        self.addCleanup(self.attr_store.close)

    def test_concurrent_same_exact_ip_coalesces_to_single_request(self):
        coord = ExitProbeCoordinator(self.score_cache, self.attr_store, ttl_hours=24)
        calls = 0
        lock = threading.Lock()
        started = threading.Event()

        def fetch():
            nonlocal calls
            with lock:
                calls += 1
            started.set()
            time.sleep(0.15)
            dual = parse_ippure_dual(
                {
                    "ip": "1.1.1.40",
                    "fraudScore": 6,
                    "isResidential": True,
                    "isBroadcast": False,
                    "asn": 13335,
                    "countryCode": "US",
                },
                expected_ip="1.1.1.40",
            )
            return {"_dual_result": dual, "attempts": 1}

        with ThreadPoolExecutor(max_workers=5) as pool:
            results = list(pool.map(lambda _: coord.probe_dual("1.1.1.40", fetch), range(5)))

        self.assertEqual(calls, 1)
        self.assertTrue(all(r["score"] == 6 and r["is_residential"] is True for r in results))
        metrics = coord.metrics()
        self.assertEqual(metrics["unique_exit_ips"], 1)
        self.assertEqual(metrics["ippure_requests_total"], 1)
        self.assertEqual(metrics["coalesced_count"], 4)

        # Second call hits fresh dual cache without making another request
        cached = coord.probe_dual("1.1.1.40", fetch)
        self.assertEqual(calls, 1)
        self.assertEqual(cached["score_source"], "daily")
        self.assertEqual(coord.metrics()["cache_hits"], 1)

    def test_same_slash24_different_exact_ips_never_share_cache(self):
        coord = ExitProbeCoordinator(self.score_cache, self.attr_store, ttl_hours=24)
        calls = []

        def make_fetch(ip: str, score: int, res: bool):
            def fetch():
                calls.append(ip)
                dual = parse_ippure_dual(
                    {"ip": ip, "fraudScore": score, "isResidential": res, "isBroadcast": False},
                    expected_ip=ip,
                )
                return {"_dual_result": dual}
            return fetch

        r1 = coord.probe_dual("1.1.1.1", make_fetch("1.1.1.1", 5, True))
        r2 = coord.probe_dual("1.1.1.2", make_fetch("1.1.1.2", 80, False))
        self.assertEqual(calls, ["1.1.1.1", "1.1.1.2"])
        self.assertEqual((r1["score"], r1["is_residential"]), (5, True))
        self.assertEqual((r2["score"], r2["is_residential"]), (80, False))
        self.assertEqual(coord.metrics()["unique_exit_ips"], 2)
        self.assertEqual(coord.metrics()["ippure_requests_total"], 2)

    def test_429_keeps_valid_attributes_without_reusing_expired_score(self):
        cd = PurityCooldown()
        coord = ExitProbeCoordinator(self.score_cache, self.attr_store, ttl_hours=24, cooldown=cd)
        # Seed historical score & valid attribute
        self.score_cache._write("8.8.8.10", "score", {"score": 11, "country": "US"})
        seed = parse_ippure_dual({"ip": "8.8.8.10", "isResidential": True, "isBroadcast": False})
        self.attr_store.upsert(seed.attributes)
        # Force score date to yesterday so it triggers live refresh
        with self.score_cache._db:
            self.score_cache._db.execute(
                "UPDATE scores SET checked_at='2026-01-01T00:00:00+08:00' WHERE ip='8.8.8.10'"
            )

        def fetch_429():
            return {"measured": False, "score": None, "rate_limited": True, "score_error": "HTTP 429"}

        res = coord.probe_dual("8.8.8.10", fetch_429)
        self.assertEqual(coord.metrics()["rate_limited_count"], 1)
        self.assertIsNone(res["score"])
        self.assertEqual(res["score_source"], "none")
        self.assertEqual(self.score_cache._read("8.8.8.10", "score")[0], 11)
        self.assertIs(res["is_residential"], True)
        self.assertIs(res["is_broadcast"], False)

    def test_exit_only_mode_makes_zero_requests(self):
        coord = ExitProbeCoordinator(self.score_cache, self.attr_store)
        called = False

        def fetch():
            nonlocal called
            called = True
            return {}

        res = coord.probe_dual("1.1.1.99", fetch, enabled=False)
        self.assertFalse(called)
        self.assertEqual(res["attr_status"], "disabled")
        self.assertEqual(coord.metrics()["ippure_requests_total"], 0)


if __name__ == "__main__":
    unittest.main()
