"""Independent exit_attributes table stored in ip_scores.sqlite3 (WAL mode).

Strictly separated from the ``scores`` table (fraudScore Track A).
Stage 1 columns only: ip, ip_family, source, schema_version,
is_residential, is_broadcast, asn, as_organization, country_code,
status, error_reason, checked_at, expires_at.
"""
from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import threading
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.ippure_parser import (
    SCHEMA_VERSION_IPPURE,
    SOURCE_IPPURE,
    ExitAttributePayload,
    normalize_exact_ip,
)
from app.names import valid_country_code
from app.purity_history import _replace_history
from app.schedule import now_cst
from app.score_cache import score_fresh, valid_score

log = logging.getLogger(__name__)
SCORE_DB = "ip_scores.sqlite3"
CST = timezone(timedelta(hours=8))

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS exit_attributes (
    ip              TEXT NOT NULL,
    ip_family       TEXT NOT NULL CHECK (ip_family IN ('ipv4', 'ipv6')),
    source          TEXT NOT NULL,
    schema_version  TEXT NOT NULL,
    is_residential  INTEGER,
    is_broadcast    INTEGER,
    asn             INTEGER,
    as_organization TEXT,
    country_code    TEXT,
    status          TEXT NOT NULL CHECK (status IN ('valid', 'partial', 'ip_mismatch', 'failed', 'expired')),
    error_reason    TEXT,
    checked_at      TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    PRIMARY KEY (ip, ip_family, source)
);
CREATE INDEX IF NOT EXISTS idx_exit_attr_filters
    ON exit_attributes (source, status, is_residential, is_broadcast, country_code);
CREATE INDEX IF NOT EXISTS idx_exit_attr_asn
    ON exit_attributes (asn);
CREATE INDEX IF NOT EXISTS idx_exit_attr_expires
    ON exit_attributes (expires_at);
"""


def _connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=5.0, check_same_thread=False)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn
    except Exception:
        conn.close()
        raise


def _bool_int(value: bool | None) -> int | None:
    if value is True:
        return 1
    if value is False:
        return 0
    return None


def _int_bool(value: Any) -> bool | None:
    if value is None:
        return None
    return bool(int(value))


def _row_to_dict(row: sqlite3.Row, *, now_iso: str | None = None) -> dict:
    expires_at = row["expires_at"]
    status = row["status"]
    if now_iso and status in ("valid", "partial") and isinstance(expires_at, str) and expires_at <= now_iso:
        status = "expired"
    return {
        "ip": row["ip"],
        "ip_family": row["ip_family"],
        "source": row["source"],
        "schema_version": row["schema_version"],
        "is_residential": _int_bool(row["is_residential"]),
        "is_broadcast": _int_bool(row["is_broadcast"]),
        "asn": row["asn"],
        "as_organization": row["as_organization"],
        "country_code": row["country_code"],
        "status": status,
        "error_reason": row["error_reason"],
        "checked_at": row["checked_at"],
        "expires_at": expires_at,
    }


def _has_table(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    return row is not None


class ExitAttributeStore:
    def __init__(self, directory: Path):
        self.path = Path(directory) / SCORE_DB
        self._lock = threading.Lock()
        self._db: sqlite3.Connection | None = None
        self.failed = False
        try:
            self._db = _connect(self.path)
            self._db.executescript(SCHEMA_SQL)
        except sqlite3.Error as exc:
            self._disable(exc)

    def close(self) -> None:
        with self._lock:
            if self._db is not None:
                self._db.close()
                self._db = None

    def _disable(self, error: Exception) -> None:
        self.failed = True
        if self._db is not None:
            try:
                self._db.close()
            except sqlite3.Error:
                pass
            self._db = None
        log.warning("exit attribute store unavailable: %s", type(error).__name__)

    def get(self, ip: str | None, ip_family: str | None = None, source: str = SOURCE_IPPURE) -> dict | None:
        norm_ip, norm_fam = normalize_exact_ip(ip)
        if not norm_ip or not norm_fam:
            return None
        fam = ip_family or norm_fam
        with self._lock:
            if self._db is None:
                return None
            try:
                row = self._db.execute(
                    "SELECT * FROM exit_attributes WHERE ip=? AND ip_family=? AND source=?",
                    (norm_ip, fam, source),
                ).fetchone()
                if not row:
                    return None
                return _row_to_dict(row, now_iso=now_cst().isoformat(timespec="seconds"))
            except sqlite3.Error as exc:
                self._disable(exc)
                return None

    def is_fresh(self, entry: dict | None, now: datetime | None = None) -> bool:
        if not entry or entry.get("status") not in ("valid", "partial"):
            return False
        expires = entry.get("expires_at")
        if not isinstance(expires, str) or not expires:
            return False
        current = (now or now_cst()).isoformat(timespec="seconds")
        return expires > current

    def upsert(self, payload: ExitAttributePayload, *, ttl_hours: int = 24,
               now: datetime | None = None) -> bool:
        """Store valid/partial attribute payload.

        ip_mismatch and failed NEVER overwrite an existing valid/partial row.
        """
        if payload.status not in ("valid", "partial"):
            return False
        norm_ip, norm_fam = normalize_exact_ip(payload.ip)
        if not norm_ip or not norm_fam:
            return False
        ts = now or now_cst()
        checked_at = ts.isoformat(timespec="seconds")
        expires_at = (ts + timedelta(hours=max(1, min(int(ttl_hours), 720)))).isoformat(timespec="seconds")
        with self._lock:
            if self._db is None:
                return False
            try:
                with self._db:
                    self._db.execute(
                        """INSERT INTO exit_attributes (
                            ip, ip_family, source, schema_version,
                            is_residential, is_broadcast, asn, as_organization,
                            country_code, status, error_reason, checked_at, expires_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(ip, ip_family, source) DO UPDATE SET
                            schema_version = excluded.schema_version,
                            is_residential = excluded.is_residential,
                            is_broadcast = excluded.is_broadcast,
                            asn = excluded.asn,
                            as_organization = excluded.as_organization,
                            country_code = excluded.country_code,
                            status = excluded.status,
                            error_reason = excluded.error_reason,
                            checked_at = excluded.checked_at,
                            expires_at = excluded.expires_at""",
                        (
                            norm_ip,
                            payload.ip_family or norm_fam,
                            payload.source or SOURCE_IPPURE,
                            payload.schema_version or SCHEMA_VERSION_IPPURE,
                            _bool_int(payload.is_residential),
                            _bool_int(payload.is_broadcast),
                            payload.asn if type(payload.asn) is int and payload.asn > 0 else None,
                            payload.as_organization[:128] if payload.as_organization else None,
                            valid_country_code(payload.country_code),
                            payload.status,
                            payload.error_reason[:128] if payload.error_reason else None,
                            checked_at,
                            expires_at,
                        ),
                    )
                return True
            except sqlite3.Error as exc:
                self._disable(exc)
                return False


def get_attributes_for_ip(directory: Path, ip: str | None) -> dict | None:
    norm_ip, norm_fam = normalize_exact_ip(ip)
    path = Path(directory) / SCORE_DB
    if not norm_ip or not norm_fam or not path.exists():
        return None
    with closing(_connect(path)) as conn:
        if not _has_table(conn, "exit_attributes"):
            return None
        row = conn.execute(
            "SELECT * FROM exit_attributes WHERE ip=? AND ip_family=? AND source=?",
            (norm_ip, norm_fam, SOURCE_IPPURE),
        ).fetchone()
        return _row_to_dict(row, now_iso=now_cst().isoformat(timespec="seconds")) if row else None


def _load_history_meta(cfg) -> dict[str, dict]:
    """Map exit_hash -> {sources, names, country} from purity_history.json."""
    path = cfg.path.parent / "purity_history.json"
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return {}
    except (OSError, ValueError):
        return {}
    subscriptions = {item["id"]: item.get("name") or "未命名"
                     for item in cfg.subscriptions if item.get("id")}
    meta: dict[str, dict] = {}
    for entry in raw.values():
        if not isinstance(entry, dict):
            continue
        eh = entry.get("exit_hash")
        if not isinstance(eh, str) or not eh:
            continue
        bucket = meta.setdefault(eh, {"sources": [], "names": [], "country": None, "count": 0})
        bucket["count"] += 1
        if not bucket["country"]:
            bucket["country"] = valid_country_code(entry.get("country"))
        for sid in entry.get("source_ids") or []:
            label = subscriptions.get(sid)
            if label and label not in bucket["sources"]:
                bucket["sources"].append(label)
        name = entry.get("name")
        if isinstance(name, str) and name and name not in bucket["names"]:
            bucket["names"].append(name)
    return meta


def list_merged_exit_attributes(
    cfg,
    *,
    q: str = "",
    country: str = "",
    asn: int | None = None,
    is_residential: str = "all",
    is_broadcast: str = "all",
    attr_status: str = "",
    comparison: str = "lt",
    threshold: float | None = None,
    page: int = 1,
    size: int = 20,
) -> dict:
    db_path = cfg.path.parent / SCORE_DB
    safe_page = max(1, int(page))
    safe_size = max(1, min(int(size), 100))
    if not db_path.exists():
        return {"items": [], "total": 0, "page": safe_page, "size": safe_size, "countries": []}

    now_iso = now_cst().isoformat(timespec="seconds")
    merged: dict[str, dict] = {}
    with closing(_connect(db_path)) as conn:
        if _has_table(conn, "scores"):
            for ip, score, s_country, checked_at in conn.execute(
                "SELECT ip, score, country, checked_at FROM scores "
                "WHERE metric='score' AND method='fraud-v1' ORDER BY checked_at DESC, ip"
            ).fetchall():
                norm_ip, fam = normalize_exact_ip(ip)
                if not norm_ip:
                    continue
                item = merged.setdefault(norm_ip, {
                    "ip": norm_ip,
                    "ip_family": fam,
                    "score": None,
                    "country": None,
                    "attr_status": None,
                    "is_residential": None,
                    "is_broadcast": None,
                    "asn": None,
                    "as_organization": None,
                    "checked_at": None,
                    "expires_at": None,
                    "updated": checked_at,
                    "sources": [],
                    "names": [],
                })
                if valid_score("score", score):
                    item["score"] = score
                    item["score_checked_at"] = checked_at
                    item["score_fresh"] = score_fresh(checked_at)
                if not item["country"]:
                    item["country"] = valid_country_code(s_country)
                if not item["updated"] or (checked_at and checked_at > item["updated"]):
                    item["updated"] = checked_at

        if _has_table(conn, "exit_attributes"):
            for r in conn.execute(
                "SELECT * FROM exit_attributes WHERE source=?", (SOURCE_IPPURE,)
            ).fetchall():
                d = _row_to_dict(r, now_iso=now_iso)
                ip = d["ip"]
                item = merged.setdefault(ip, {
                    "ip": ip,
                    "ip_family": d["ip_family"],
                    "score": None,
                    "country": None,
                    "attr_status": None,
                    "is_residential": None,
                    "is_broadcast": None,
                    "asn": None,
                    "as_organization": None,
                    "checked_at": None,
                    "expires_at": None,
                    "updated": d["checked_at"],
                    "sources": [],
                    "names": [],
                })
                item["attr_status"] = d["status"]
                item["is_residential"] = d["is_residential"]
                item["is_broadcast"] = d["is_broadcast"]
                item["asn"] = d["asn"]
                item["as_organization"] = d["as_organization"]
                item["checked_at"] = d["checked_at"]
                item["expires_at"] = d["expires_at"]
                if d["country_code"]:
                    item["country"] = d["country_code"]
                if not item["updated"] or (d["checked_at"] and d["checked_at"] > item["updated"]):
                    item["updated"] = d["checked_at"]

    history_meta = _load_history_meta(cfg)
    for ip, item in merged.items():
        eh = hashlib.sha256(ip.encode()).hexdigest()
        meta = history_meta.get(eh)
        if meta:
            item["sources"] = meta["sources"]
            item["names"] = meta["names"]
            if not item["country"]:
                item["country"] = meta["country"]

    rows = list(merged.values())
    countries = sorted({r["country"] or "unknown" for r in rows})

    if country:
        if country.lower() == "unknown":
            rows = [r for r in rows if not r["country"]]
        else:
            code = country.upper()
            rows = [r for r in rows if r["country"] == code]
    if asn is not None:
        rows = [r for r in rows if r["asn"] == int(asn)]
    for field, val in (("is_residential", is_residential), ("is_broadcast", is_broadcast)):
        if val == "true":
            rows = [r for r in rows if r[field] is True]
        elif val == "false":
            rows = [r for r in rows if r[field] is False]
        elif val == "unknown":
            rows = [r for r in rows if r[field] is None]
    if attr_status:
        rows = [r for r in rows if (r["attr_status"] or "unknown") == attr_status]
    if threshold is not None:
        rows = [
            r for r in rows
            if r["score"] is not None and (r["score"] < threshold if comparison == "lt" else r["score"] > threshold)
        ]
    term = (normalize_exact_ip(q)[0] or q.strip()).casefold()
    if term:
        rows = [
            r for r in rows
            if any(
                term in str(v).casefold()
                for v in (r["ip"], r["country"] or "", r["asn"] or "", r["as_organization"] or "", *r["sources"], *r["names"])
            )
        ]

    rows.sort(key=lambda r: (r["score"] is None, r["score"] if r["score"] is not None else 999, r["ip"]))
    total = len(rows)
    max_page = max(1, (total + safe_size - 1) // safe_size)
    safe_page = min(safe_page, max_page)
    start = (safe_page - 1) * safe_size
    return {
        "items": rows[start:start + safe_size],
        "total": total,
        "page": safe_page,
        "size": safe_size,
        "countries": countries,
    }


def _count_history_nodes(cfg, target_ips: set[str] | None) -> int:
    path = cfg.path.parent / "purity_history.json"
    if not path.exists():
        return 0
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return 0
    except (OSError, ValueError):
        return 0
    if target_ips is None:
        return len(raw)
    hashes = {hashlib.sha256(ip.encode()).hexdigest() for ip in target_ips}
    return sum(
        1 for entry in raw.values()
        if isinstance(entry, dict) and entry.get("exit_hash") in hashes
    )


def clear_preview(cfg, scope: str, ip: str | None = None) -> dict:
    db_path = cfg.path.parent / SCORE_DB
    now_iso = now_cst().isoformat(timespec="seconds")
    affected_score_rows = 0
    affected_attr_rows = 0
    affected_ips: set[str] = set()
    target_ip = normalize_exact_ip(ip)[0] if scope == "ip" else None

    if db_path.exists():
        with closing(_connect(db_path)) as conn:
            has_scores = _has_table(conn, "scores")
            has_attrs = _has_table(conn, "exit_attributes")
            if scope == "all":
                if has_scores:
                    rows = conn.execute("SELECT DISTINCT ip FROM scores").fetchall()
                    affected_score_rows = conn.execute("SELECT COUNT(*) FROM scores").fetchone()[0]
                    affected_ips.update(r[0] for r in rows)
                if has_attrs:
                    rows = conn.execute("SELECT DISTINCT ip FROM exit_attributes").fetchall()
                    affected_attr_rows = conn.execute("SELECT COUNT(*) FROM exit_attributes").fetchone()[0]
                    affected_ips.update(r[0] for r in rows)
            elif scope == "ip" and target_ip:
                if has_scores:
                    affected_score_rows = conn.execute("SELECT COUNT(*) FROM scores WHERE ip=?", (target_ip,)).fetchone()[0]
                    if affected_score_rows:
                        affected_ips.add(target_ip)
                if has_attrs:
                    affected_attr_rows = conn.execute("SELECT COUNT(*) FROM exit_attributes WHERE ip=?", (target_ip,)).fetchone()[0]
                    if affected_attr_rows:
                        affected_ips.add(target_ip)
            elif scope == "expired" and has_attrs:
                rows = conn.execute(
                    "SELECT DISTINCT ip FROM exit_attributes WHERE expires_at <= ? OR status='expired'",
                    (now_iso,),
                ).fetchall()
                affected_attr_rows = conn.execute(
                    "SELECT COUNT(*) FROM exit_attributes WHERE expires_at <= ? OR status='expired'",
                    (now_iso,),
                ).fetchone()[0]
                affected_ips.update(r[0] for r in rows)

    history_nodes = (
        _count_history_nodes(cfg, None) if scope == "all"
        else _count_history_nodes(cfg, affected_ips) if scope in ("ip",)
        else 0
    )
    return {
        "scope": scope,
        "affected_exits": len(affected_ips),
        "affected_score_rows": int(affected_score_rows),
        "affected_attribute_rows": int(affected_attr_rows),
        "affected_history_nodes": int(history_nodes),
    }


def clear_exit_cache(cfg, scope: str, ip: str | None = None) -> dict:
    db_path = cfg.path.parent / SCORE_DB
    hist_path = cfg.path.parent / "purity_history.json"
    now_iso = now_cst().isoformat(timespec="seconds")
    cleared_scores = 0
    cleared_attrs = 0
    cleared_history = 0
    target_ip = normalize_exact_ip(ip)[0] if scope == "ip" else None

    def _prepare_and_write_history() -> int:
        if scope not in ("all", "ip"):
            return 0
        if hist_path.exists():
            try:
                raw = json.loads(hist_path.read_text(encoding="utf-8"))
                if not isinstance(raw, dict):
                    raw = {}
            except (ValueError, json.JSONDecodeError):
                raw = {}
        else:
            raw = {}
        if scope == "all":
            removed = len(raw)
            remaining = {}
            # Always write {} even if history file did not exist yet so old YAML cannot resurrect scores.
            _replace_history(hist_path, b"{}")
            return removed
        target_hash = hashlib.sha256((target_ip or "").encode()).hexdigest()
        remaining = {
            k: v for k, v in raw.items()
            if not isinstance(v, dict) or v.get("exit_hash") != target_hash
        }
        removed = len(raw) - len(remaining)
        if removed:
            _replace_history(hist_path, json.dumps(remaining, ensure_ascii=False, indent=2).encode())
        return removed

    if db_path.exists():
        with closing(_connect(db_path)) as conn, conn:
            conn.execute("BEGIN EXCLUSIVE")
            has_scores = _has_table(conn, "scores")
            has_attrs = _has_table(conn, "exit_attributes")
            if scope == "all":
                if has_scores:
                    cleared_scores = conn.execute("DELETE FROM scores").rowcount
                if has_attrs:
                    cleared_attrs = conn.execute("DELETE FROM exit_attributes").rowcount
            elif scope == "ip" and target_ip:
                if has_scores:
                    cleared_scores = conn.execute("DELETE FROM scores WHERE ip=?", (target_ip,)).rowcount
                if has_attrs:
                    cleared_attrs = conn.execute("DELETE FROM exit_attributes WHERE ip=?", (target_ip,)).rowcount
            elif scope == "expired" and has_attrs:
                cleared_attrs = conn.execute(
                    "DELETE FROM exit_attributes WHERE expires_at <= ? OR status='expired'",
                    (now_iso,),
                ).rowcount
            # Write history BEFORE SQLite commits so any history write failure rolls back the DB transaction.
            cleared_history = _prepare_and_write_history()
    else:
        cleared_history = _prepare_and_write_history()

    return {
        "ok": True,
        "cleared_scores": int(cleared_scores),
        "cleared_attributes": int(cleared_attrs),
        "cleared_history": int(cleared_history),
    }
