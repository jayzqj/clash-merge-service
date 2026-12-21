"""Wave 2 Phase 03 tests: IPPure whitelist dual-track parser & independent exit_attributes store."""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.attribute_store import ExitAttributeStore, SCORE_DB
from app.ippure_parser import parse_ippure_dual

CST = timezone(timedelta(hours=8))


class IppureDualTrackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_full_valid_dual_track_response(self):
        res = parse_ippure_dual(
            {
                "ip": "1.1.1.10",
                "fraudScore": 7,
                "isResidential": True,
                "isBroadcast": False,
                "asn": 13335,
                "asOrganization": " Example ISP ",
                "countryCode": "us",
                # Extra unreturned/unwanted fields must be ignored cleanly
                "mobile": True,
                "hosting": False,
                "dual_isp": True,
            },
            expected_ip="1.1.1.10",
        )
        self.assertEqual(res.status, "ok")
        self.assertTrue(res.purity.score_valid)
        self.assertEqual(res.purity.score, 7)
        self.assertEqual(res.attributes.status, "valid")
        self.assertIs(res.attributes.is_residential, True)
        self.assertIs(res.attributes.is_broadcast, False)
        self.assertEqual(res.attributes.asn, 13335)
        self.assertEqual(res.attributes.as_organization, "Example ISP")
        self.assertEqual(res.attributes.country_code, "US")
        for forbidden in ("mobile", "business", "hosting", "native", "dual_isp"):
            self.assertFalse(hasattr(res.attributes, forbidden))

    def test_missing_fraud_score_still_saves_valid_attributes(self):
        res = parse_ippure_dual(
            {
                "ip": "8.8.8.20",
                "isResidential": True,
                "isBroadcast": False,
                "asn": "AS15169",
                "asOrganization": "Google LLC",
                "countryCode": "US",
            },
            expected_ip="8.8.8.20",
        )
        self.assertEqual(res.status, "ok")
        self.assertFalse(res.purity.score_valid)
        self.assertIsNone(res.purity.score)
        self.assertEqual(res.attributes.status, "valid")
        self.assertEqual(res.attributes.asn, 15169)

    def test_missing_booleans_stay_null_never_false(self):
        res = parse_ippure_dual(
            {
                "ip": "2606:4700::1",
                "fraudScore": 12,
                "asn": 13335,
                "countryCode": "SG",
                # String/int values must NOT be coerced to bool
                "isResidential": "true",
                "isBroadcast": 0,
            },
            expected_ip="2606:4700::1",
            verified_ipv6=True,
        )
        self.assertEqual(res.status, "ok")
        self.assertEqual(res.attributes.status, "partial")
        self.assertIsNone(res.attributes.is_residential)
        self.assertIsNone(res.attributes.is_broadcast)

        store = ExitAttributeStore(self.dir)
        self.addCleanup(store.close)
        self.assertTrue(store.upsert(res.attributes, ttl_hours=24))
        saved = store.get("2606:4700::1", "ipv6")
        self.assertIsNone(saved["is_residential"])
        self.assertIsNone(saved["is_broadcast"])
        self.assertEqual(saved["status"], "partial")

        conn = sqlite3.connect(str(self.dir / SCORE_DB))
        try:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(exit_attributes)").fetchall()}
            for forbidden in ("mobile", "business", "hosting", "native", "dual_isp"):
                self.assertNotIn(forbidden, cols)
            raw = conn.execute(
                "SELECT is_residential, is_broadcast FROM exit_attributes WHERE ip='2606:4700::1'"
            ).fetchone()
            self.assertEqual(raw, (None, None))
        finally:
            conn.close()

    def test_ip_mismatch_and_family_mismatch_never_overwrite_valid_cache(self):
        store = ExitAttributeStore(self.dir)
        self.addCleanup(store.close)
        good = parse_ippure_dual(
            {"ip": "1.1.1.10", "fraudScore": 5, "isResidential": True, "isBroadcast": False, "countryCode": "US"},
            expected_ip="1.1.1.10",
        )
        self.assertTrue(store.upsert(good.attributes))

        mismatch = parse_ippure_dual(
            {"ip": "9.9.9.9", "fraudScore": 90, "isResidential": False, "isBroadcast": True},
            expected_ip="1.1.1.10",
        )
        self.assertEqual(mismatch.status, "ip_mismatch")
        self.assertFalse(store.upsert(mismatch.attributes))

        fam_mismatch = parse_ippure_dual(
            {"ip": "1.1.1.10", "fraudScore": 5, "isResidential": False, "isBroadcast": True},
            verified_ipv6=True,
        )
        self.assertEqual(fam_mismatch.status, "ip_mismatch")
        self.assertFalse(store.upsert(fam_mismatch.attributes))

        saved = store.get("1.1.1.10", "ipv4")
        self.assertIs(saved["is_residential"], True)
        self.assertIs(saved["is_broadcast"], False)
        self.assertEqual(saved["status"], "valid")

    def test_ttl_expiration_marks_status_expired(self):
        store = ExitAttributeStore(self.dir)
        self.addCleanup(store.close)
        past = datetime.now(CST) - timedelta(hours=48)
        good = parse_ippure_dual(
            {"ip": "1.1.1.25", "isResidential": True, "isBroadcast": False},
            expected_ip="1.1.1.25",
        )
        self.assertTrue(store.upsert(good.attributes, ttl_hours=24, now=past))
        saved = store.get("1.1.1.25", "ipv4")
        self.assertEqual(saved["status"], "expired")
        self.assertFalse(store.is_fresh(saved))


if __name__ == "__main__":
    unittest.main()
