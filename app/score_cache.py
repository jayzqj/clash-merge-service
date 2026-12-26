"""Persist scores by exact exit IP and retry IPPure after 24 hours."""
from __future__ import annotations

import ipaddress
import logging
import sqlite3
import threading
from contextlib import closing, contextmanager, nullcontext
from datetime import datetime, timedelta
from pathlib import Path

from app.ippure import CF_SCORE_METHOD
from app.names import valid_country_code
from app.schedule import now_cst

log = logging.getLogger(__name__)
SCORE_DB = "ip_scores.sqlite3"
SCORE_TTL = timedelta(hours=24)
IG_SCORE_METHOD = f"ig-bot-v1-{CF_SCORE_METHOD}"
METRICS = {
    "score": ("purity", "measured", "exit_ip", "fraud-v1"),
    "cf_score": ("cf", "cf_measured", "cf_exit_ip", CF_SCORE_METHOD),
    "ig_score": ("ig", "ig_measured", "ig_exit_ip", IG_SCORE_METHOD),
}


def normalized_ip(value: object) -> str | None:
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return str(address)


def score_age(stamp: str | None) -> timedelta | None:
    """Only dated, non-future measurements are eligible for reuse."""
    if not isinstance(stamp, str):
        return None
    try:
        age = now_cst() - datetime.fromisoformat(stamp)
    except (ValueError, TypeError, OverflowError):
        return None
    return age if age >= timedelta(0) else None


def score_fresh(stamp: str | None) -> bool:
    age = score_age(stamp)
    return age is not None and age < SCORE_TTL


def valid_score(field: str, value: object) -> bool:
    return type(value) is int and (1 <= value <= 99 if field == "ig_score" else 0 <= value <= 100)


class CacheConflict(Exception):
    pass


def list_ip_scores(directory: Path, *, ips: set[str] | None = None) -> list[dict]:
    path = directory / SCORE_DB
    if not path.exists() or (ips is not None and not ips):
        return []
    query = ("SELECT ip, score, country, checked_at FROM scores "
             "WHERE metric='score' AND method='fraud-v1'")
    params = tuple(ips or ())
    if params:
        query += " AND ip IN (" + ",".join("?" for _ in params) + ")"
    rows = {}
    with closing(sqlite3.connect(path, timeout=5)) as database:
        database.execute("PRAGMA journal_mode=WAL;")
        database.execute("PRAGMA busy_timeout=5000;")
        if not database.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='scores'").fetchone():
            return []
        for ip, score, country, stamp in database.execute(query + " ORDER BY checked_at DESC, ip", params):
            row = rows.setdefault(ip, {"ip": ip, "updated": stamp, "names": []})
            if valid_score("score", score):
                row["score"] = score
                row["country"] = valid_country_code(country)
    return list(rows.values())


@contextmanager
def changing_ip_scores(directory: Path, ip: str | None, scores=None, create=False):
    """Commit the deletion only after the node history has been updated."""
    path = directory / SCORE_DB
    if scores is not None and not path.exists():
        with closing(ScoreCache(directory)) as cache:
            if cache.failed:
                raise sqlite3.DatabaseError()
    if not path.exists():
        yield 0
        return
    with closing(sqlite3.connect(path, timeout=5)) as database, database:
        database.execute("PRAGMA journal_mode=WAL;")
        database.execute("PRAGMA busy_timeout=5000;")
        database.execute("BEGIN EXCLUSIVE")
        if scores is not None:
            previous = {field: (value, method) for field, value, method in database.execute(
                "SELECT metric, score, method FROM scores WHERE ip=? AND metric='score'", (ip,))}
            if create and previous:
                raise CacheConflict("该出口已有评分，请直接编辑")
            if not create and not previous:
                raise CacheConflict("该出口已删除，请刷新列表")
            stamp = now_cst().isoformat()
            for field, value in scores.items():
                if field != "score":
                    continue
                method = METRICS[field][3]
                if previous.get(field) == (value, method):
                    continue
                if value is None:
                    database.execute("DELETE FROM scores WHERE ip=? AND metric=?", (ip, field))
                else:
                    database.execute("""INSERT INTO scores (ip,metric,method,score,checked_at)
                        VALUES (?,?,?,?,?) ON CONFLICT(ip,metric) DO UPDATE SET
                        method=excluded.method, score=excluded.score, checked_at=excluded.checked_at""",
                        (ip, field, method, value, stamp))
            yield 0
            return
        has_attrs = database.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='exit_attributes'"
        ).fetchone() is not None
        if ip is None:
            deleted = database.execute("DELETE FROM scores")
            if has_attrs:
                database.execute("DELETE FROM exit_attributes")
        else:
            deleted = database.execute("DELETE FROM scores WHERE ip=?", (ip,))
            if has_attrs:
                database.execute("DELETE FROM exit_attributes WHERE ip=?", (ip,))
        yield deleted.rowcount


class ScoreCache:
    def __init__(self, directory: Path):
        self._lock = threading.Lock()
        self._pending = {}
        self._db = None
        self.failed = False
        try:
            self._db = sqlite3.connect(directory / SCORE_DB, timeout=5, check_same_thread=False)
            self._db.execute("PRAGMA journal_mode=WAL;")
            self._db.execute("PRAGMA busy_timeout=5000;")
            self._db.execute("""CREATE TABLE IF NOT EXISTS scores (
                ip TEXT NOT NULL, metric TEXT NOT NULL, method TEXT NOT NULL,
                score INTEGER NOT NULL, country TEXT, checked_at TEXT NOT NULL,
                PRIMARY KEY (ip, metric))""")
        except sqlite3.Error as error:
            self._disable(error)

    def close(self):
        if self._db is not None:
            self._db.close()
            self._db = None

    def _disable(self, error):
        self.failed = True
        self.close()
        log.warning("IP score cache unavailable; continuing with live checks: %s", type(error).__name__)

    def _read(self, ip, field):
        if not ip:
            return None
        with self._lock:
            if self._db is None:
                return None
            try:
                row = self._db.execute(
                    "SELECT score, country, checked_at FROM scores WHERE ip=? AND metric=? AND method=?",
                    (ip, field, METRICS[field][3])).fetchone()
                if row and valid_score(field, row[0]) and isinstance(row[2], str):
                    return row
            except sqlite3.Error as error:
                self._disable(error)
        return None

    def fresh_score(self, ip):
        row = self._read(ip, "score")
        return row if row and score_fresh(row[2]) else None

    def _write(self, ip, field, record):
        country = valid_country_code(record.get("country")) if field == "score" else None
        with self._lock:
            if self._db is None:
                return
            stamp = now_cst().isoformat()
            try:
                with self._db:
                    self._db.execute("""INSERT INTO scores (ip, metric, method, score, country, checked_at)
                        VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(ip, metric) DO UPDATE SET
                        method=excluded.method, score=excluded.score, country=excluded.country,
                        checked_at=excluded.checked_at""",
                        (ip, field, METRICS[field][3], record[field], country, stamp))
                return stamp
            except sqlite3.Error as error:
                self._disable(error)

    def check(self, exit_ip, field, probe=None, enabled=True):
        """Serialize only equal (exit, metric) probes, never network I/O under the DB lock."""
        ip = normalized_ip(exit_ip)
        with self._lock:
            guard = self._pending.setdefault((ip, field), threading.Lock()) if ip else nullcontext()
        with guard:
            cached = self.fresh_score(ip) if field == "score" else self._read(ip, field)
            today = now_cst().date().isoformat()
            result = {}
            _, measured, ip_field, method = METRICS[field]
            if enabled and probe is not None and (not cached or (field != "score" and cached[2][:10] != today)):
                result = probe()
                observed = normalized_ip(result.get(ip_field))
                if ip and observed and ip != observed:
                    result = {METRICS[field][0] + "_ip_mismatch": True}
                    observed = None
                if observed and ip != observed:
                    ip = observed
                    cached = self.fresh_score(ip) if field == "score" else self._read(ip, field)
                matching_method = field != "cf_score" or result.get("cf_method") == method
                if result.get(measured) and matching_method and valid_score(field, result.get(field)):
                    if observed:
                        stamp = self._write(observed, field, result)
                        if field == "score":
                            result["purity_measured_at"] = stamp
                    result[field + "_source"] = "current"
                    return result
                result.update({measured: False, field: None})
            if cached:
                fresh = field == "score" or cached[2][:10] == today
                result.update({field: cached[0], measured: False, ip_field: ip,
                               field + "_source": "daily" if enabled and fresh else "history"})
                if field == "score":
                    result["purity_measured_at"] = cached[2]
                if field == "score" and enabled and fresh and not result.get("country"):
                    result["country"] = valid_country_code(cached[1])
                if field == "cf_score":
                    result["cf_method"] = method
            return result


def cache_counts(config, records: dict) -> dict:
    enabled = bool(config.data.get("purity_enabled", True))
    counts = {}
    for label, sources in (("hit", ("daily",)), ("fallback", ("history", "expired_cache"))):
        count = sum(1 for record in records.values()
                    if enabled and record.get("connected") and record.get("score_source") in sources)
        counts[f"purity_cache_{label}"] = count
        counts[f"cache_{label}_nodes"] = count
    return counts
