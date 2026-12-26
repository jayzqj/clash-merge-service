"""Replayable decision telemetry stored in an isolated SQLite DB (WAL).

Fault isolation contract: any SQLite corruption, lock timeout, or I/O
error inside ``DecisionRecorder`` is caught and logged as a warning so
subscription publication is NEVER blocked.

Security contract: raw ``dedup_key``, proxy passwords/UUIDs/private
keys, subscription URLs, webhook URLs, and tokens MUST never enter
``telemetry.sqlite3``.
"""
from __future__ import annotations

import hashlib
import json
import logging
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.fixed_exit import entry_route_group
from app.merge import dedup_key, safe_config_summary
from app.purity_history import score_rate_limited

log = logging.getLogger(__name__)
CST = timezone(timedelta(hours=8))
DB_NAME = "telemetry.sqlite3"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runs (
    run_id           TEXT PRIMARY KEY,
    kind             TEXT NOT NULL,
    mode             TEXT NOT NULL,
    started_at       TEXT NOT NULL,
    finished_at      TEXT,
    ok               INTEGER NOT NULL DEFAULT 0,
    early_finish     INTEGER NOT NULL DEFAULT 0,
    publish_version  TEXT,
    policy_snapshot  TEXT NOT NULL,
    metrics_json     TEXT
);

CREATE TABLE IF NOT EXISTS source_refs (
    run_id           TEXT NOT NULL,
    config_id        TEXT NOT NULL,
    source_id        TEXT NOT NULL,
    source_type      TEXT NOT NULL,
    source_origin    TEXT NOT NULL,
    alias_name       TEXT NOT NULL,
    upstream_exit_ip TEXT,
    imported_at      TEXT NOT NULL,
    requires_front   INTEGER CHECK (requires_front IN (0, 1)),
    PRIMARY KEY (run_id, config_id, source_id, alias_name)
);

CREATE TABLE IF NOT EXISTS config_identities (
    config_id        TEXT PRIMARY KEY,
    exit_identity_id TEXT NOT NULL,
    protocol         TEXT NOT NULL,
    norm_version     TEXT NOT NULL DEFAULT 'conservative-v1',
    server_masked    TEXT NOT NULL,
    transport        TEXT,
    diff_field_names TEXT,
    first_seen_at    TEXT NOT NULL,
    last_seen_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chain_probes (
    probe_id             TEXT PRIMARY KEY,
    run_id               TEXT NOT NULL,
    config_id            TEXT NOT NULL,
    chain_id             TEXT NOT NULL,
    front_chain_json     TEXT NOT NULL,
    core_version         TEXT,
    ip_family            TEXT,
    exit_only            INTEGER NOT NULL DEFAULT 0,
    connectivity_skipped INTEGER NOT NULL DEFAULT 0,
    targets_json         TEXT,
    attempts             INTEGER NOT NULL DEFAULT 0,
    successes            INTEGER NOT NULL DEFAULT 0,
    delay_ms             INTEGER,
    exit_elapsed_ms      REAL,
    connected            INTEGER NOT NULL DEFAULT 0,
    error_reason         TEXT
);

CREATE TABLE IF NOT EXISTS exit_observations (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id       TEXT NOT NULL,
    probe_id     TEXT NOT NULL,
    site_url     TEXT NOT NULL,
    source_group TEXT NOT NULL,
    round_no     INTEGER NOT NULL,
    observed_ip  TEXT,
    ip_family    TEXT,
    status       TEXT NOT NULL,
    error_detail TEXT,
    observed_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS publish_decisions (
    run_id           TEXT NOT NULL,
    config_id        TEXT NOT NULL,
    probe_id         TEXT,
    display_name     TEXT NOT NULL,
    protocol         TEXT NOT NULL,
    exit_ip          TEXT,
    ip_family        TEXT,
    exit_status      TEXT NOT NULL,
    country_code     TEXT,
    purity_score     INTEGER,
    purity_source    TEXT,
    score_rate_limited INTEGER,
    attr_status      TEXT,
    is_residential   INTEGER,
    is_broadcast     INTEGER,
    asn              INTEGER,
    as_organization  TEXT,
    network_source   TEXT,
    attr_checked_at  TEXT,
    attr_expires_at  TEXT,
    attr_error_reason TEXT,
    exit_group_key   TEXT,
    entry_group_id   TEXT,
    decision_role    TEXT NOT NULL,
    standby_rank     INTEGER,
    winner_config_id TEXT,
    reject_stage     TEXT,
    reject_reason    TEXT,
    tie_break_basis  TEXT,
    front_config_id  TEXT,
    assigned_groups  TEXT,
    PRIMARY KEY (run_id, config_id)
);

CREATE INDEX IF NOT EXISTS idx_decisions_query
    ON publish_decisions (run_id, decision_role, reject_stage, country_code, is_residential, is_broadcast);
CREATE INDEX IF NOT EXISTS idx_decisions_group
    ON publish_decisions (run_id, exit_group_key, standby_rank);
CREATE INDEX IF NOT EXISTS idx_obs_probe
    ON exit_observations (run_id, probe_id);
"""

_POLICY_KEYS = (
    "purity_attr_mode",
    "purity_enabled",
    "purity_filter_enabled",
    "purity_threshold",
    "connectivity_enabled",
    "connectivity_rounds",
    "connectivity_batch_size",
    "exit_verification",
    "exit_policy",
    "exit_dedup_enabled",
    "included_countries",
    "excluded_protocols",
    "attribute_ttl_hours",
    "attribute_filter_enabled",
    "attribute_require_residential",
    "attribute_forbid_broadcast",
    "attribute_group_enabled",
    "decision_retention_runs",
)

_METRIC_KEYS = (
    "total_in",
    "country_excluded",
    "country_kept",
    "internal_server_excluded",
    "internal_server_kept",
    "dedup_removed",
    "dedup_kept",
    "prefilter_excluded",
    "prefilter_kept",
    "protocol_input",
    "protocol_excluded",
    "protocol_kept",
    "exit_history_skipped",
    "exit_history_kept",
    "connectivity_total",
    "connectivity_passed",
    "connectivity_excluded",
    "connectivity_retested",
    "connectivity_recovered",
    "connectivity_kept",
    "fixed_exit_excluded",
    "fixed_exit_kept",
    "country_review_excluded",
    "country_review_kept",
    "purity_filter_excluded",
    "purity_filter_kept",
    "attribute_filter_input",
    "attribute_filter_excluded",
    "attribute_filter_kept",
    "renamed_keyword_excluded",
    "renamed_keyword_kept",
    "chain_precheck_input",
    "chain_precheck_excluded",
    "chain_precheck_kept",
    "exit_dedup_removed",
    "exit_dedup_kept",
    "chain_final_excluded",
    "chain_dependency_excluded",
    "chain_dependency_kept",
    "proxies_out",
    "purity_measured",
    "purity_unmeasured",
    "purity_mismatched_exit_ip",
    "unique_exit_ips",
    "ippure_requests_total",
    "cache_hits",
    "coalesced_count",
    "rate_limited_count",
    "unique_ips",
    "requests",
    "coalesced",
    "http_429",
    "completed_nodes",
    "total_nodes",
    "skipped_nodes",
    "early_finish",
    "hot_check",
    "hot_check_saved",
    "hot_check_input",
)

FUNNEL_STAGES: tuple[tuple[str, str, str, str, str], ...] = (
    ("country_initial", "地区初筛", "total_in", "country_kept", "country_excluded"),
    ("internal_server", "内网地址", "country_kept", "internal_server_kept", "internal_server_excluded"),
    ("dedup", "配置去重", "internal_server_kept", "dedup_kept", "dedup_removed"),
    ("prefilter", "关键词初筛", "dedup_kept", "prefilter_kept", "prefilter_excluded"),
    ("protocol_filter", "协议过滤", "protocol_input", "protocol_kept", "protocol_excluded"),
    ("exit_history", "历史动态预排除", "protocol_kept", "exit_history_kept", "exit_history_skipped"),
    ("connectivity", "连通性检测", "connectivity_total", "connectivity_passed", "connectivity_excluded"),
    ("fixed_exit", "固定出口验证", "connectivity_passed", "fixed_exit_kept", "fixed_exit_excluded"),
    ("country_review", "地区复核", "fixed_exit_kept", "country_review_kept", "country_review_excluded"),
    ("purity_filter", "纯净度过滤", "country_review_kept", "purity_filter_kept", "purity_filter_excluded"),
    ("attribute_filter", "出口属性筛选", "attribute_filter_input", "attribute_filter_kept", "attribute_filter_excluded"),
    ("renamed_filter", "改名后关键词", "attribute_filter_kept", "renamed_keyword_kept", "renamed_keyword_excluded"),
    ("chain_precheck", "前置预检", "chain_precheck_input", "chain_precheck_kept", "chain_precheck_excluded"),
    ("exit_dedup", "同出口同协议择优", "chain_precheck_kept", "exit_dedup_kept", "exit_dedup_removed"),
    ("chain_filter", "链式依赖终检", "exit_dedup_kept", "chain_dependency_kept", "chain_final_excluded"),
)


def now_iso() -> str:
    return datetime.now(CST).isoformat(timespec="seconds")


def new_run_id() -> str:
    return datetime.now(CST).strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)


def chain_id_for(config_id: str, front_chain_config_ids: list[str] | tuple[str, ...]) -> str:
    payload = f"{config_id}|" + ",".join(front_chain_config_ids)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def ip_family_of(ip: str | None) -> str | None:
    if not isinstance(ip, str) or not ip.strip():
        return None
    return "ipv6" if ":" in ip else "ipv4"


def _bool_int(value: Any) -> int | None:
    if value is True:
        return 1
    if value is False:
        return 0
    return None


def _int_bool(value: Any) -> bool | None:
    if value is None:
        return None
    return bool(int(value))


def _sanitized_policy(cfg_data: dict | None) -> dict:
    data = cfg_data or {}
    return {k: data.get(k) for k in _POLICY_KEYS if k in data}


def _sanitized_metrics(report: dict | None) -> dict:
    data = report or {}
    out = {}
    for k in _METRIC_KEYS:
        if k in data:
            v = data[k]
            if isinstance(v, (int, float, bool)) or v is None:
                out[k] = v
    # Normalize probe coordinator metric keys for the frontend contract.
    aliases = (
        ("unique_exit_ips", "unique_ips"),
        ("ippure_requests_total", "requests"),
        ("coalesced_count", "coalesced"),
        ("rate_limited_count", "http_429"),
    )
    for canonical, legacy in aliases:
        if canonical not in out and legacy in out:
            out[canonical] = out[legacy]
    return out


def telemetry_path(cfg_path: Path) -> Path:
    return Path(cfg_path).parent / DB_NAME


def _connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=5.0)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn
    except Exception:
        conn.close()
        raise


def init_db(path: Path) -> sqlite3.Connection:
    conn = _connect(path)
    try:
        conn.executescript(SCHEMA_SQL)
        if "requires_front" not in {row[1] for row in conn.execute("PRAGMA table_info(source_refs)")}:
            # NULL distinguishes older runs without role evidence from a verified direct role.
            conn.execute("ALTER TABLE source_refs ADD COLUMN requires_front INTEGER CHECK (requires_front IN (0, 1))")
        if "targets_json" not in {row[1] for row in conn.execute("PRAGMA table_info(chain_probes)")}:
            conn.execute("ALTER TABLE chain_probes ADD COLUMN targets_json TEXT")
        existing_cols = {
            r[1] for r in conn.execute("PRAGMA table_info(publish_decisions)").fetchall()
        }
        for col_name, col_type in (
            ("attr_checked_at", "TEXT"),
            ("attr_expires_at", "TEXT"),
            ("attr_error_reason", "TEXT"),
            ("network_source", "TEXT"),
            ("entry_group_id", "TEXT"),
            ("score_rate_limited", "INTEGER"),
        ):
            if col_name not in existing_cols:
                conn.execute(f"ALTER TABLE publish_decisions ADD COLUMN {col_name} {col_type}")
        return conn
    except Exception:
        conn.close()
        raise


def prune_old_runs(conn: sqlite3.Connection, keep_runs: int) -> int:
    keep = max(5, min(int(keep_runs or 30), 200))
    rows = conn.execute(
        "SELECT run_id FROM runs ORDER BY started_at DESC, run_id DESC LIMIT -1 OFFSET ?",
        (keep,),
    ).fetchall()
    old_ids = [r[0] for r in rows]
    if not old_ids:
        return 0
    placeholders = ",".join("?" for _ in old_ids)
    for table in ("publish_decisions", "exit_observations", "chain_probes", "source_refs", "runs"):
        conn.execute(f"DELETE FROM {table} WHERE run_id IN ({placeholders})", old_ids)
    conn.execute(
        "DELETE FROM config_identities "
        "WHERE config_id NOT IN (SELECT config_id FROM publish_decisions) "
        "AND config_id NOT IN (SELECT config_id FROM source_refs) "
        "AND config_id NOT IN (SELECT config_id FROM chain_probes)"
    )
    return len(old_ids)


def source_group_for_url(url: str) -> str:
    lower = (url or "").lower()
    if "api.ipquery.io" in lower:
        return "ipquery"
    if "api.ipinfo.io" in lower:
        return "ipinfo"
    if "ippure" in lower:
        return "ippure"
    if "cdn-cgi/trace" in lower:
        return "trace"
    if "api.ip.sb/geoip" in lower:
        return "ipsb"
    if any(tok in lower for tok in ("api6.", "ipv6.")):
        return "v6"
    if any(tok in lower for tok in ("ip.3322.net", "ipv4.ddnspod.com")):
        return "cn_v4"
    if any(tok in lower for tok in ("v4.ident.me", "ipv4.ip.sb")):
        return "backup_v4"
    return "primary_v4"


def _compute_exit_status(record: dict) -> str:
    if record.get("exit_unverified"):
        return "unverified"
    rej = record.get("exit_rejection")
    if rej == "本轮出口变化":
        return "dynamic"
    if rej == "历史出口变化":
        return "changed"
    if rej == "出口验证不足":
        return "insufficient"
    if record.get("dynamic_exit_passed"):
        return "subnet_rotated" if record.get("exit_rotation") == "subnet" else "dynamic"
    if record.get("fixed_exit"):
        return "fixed"
    if record.get("exit_ip"):
        return "fixed"
    return "not_probed"


class DecisionRecorder:
    """Best-effort recorder writing one run's replayable decisions to telemetry.sqlite3."""

    def __init__(self, cfg, *, kind: str = "full", mode: str | None = None,
                 run_id: str | None = None):
        self.db_path = telemetry_path(cfg.path)
        self.keep_runs = getattr(cfg, "decision_retention_runs", 30)
        self.kind = kind
        self.mode = mode or getattr(cfg, "purity_attr_mode", "shadow")
        self.run_id = run_id or new_run_id()
        # Only equality within this run is needed. Never persist the key.
        self._entry_key = secrets.token_bytes(32)
        self.started_at = now_iso()
        self.policy = _sanitized_policy(getattr(cfg, "data", {}))
        self._disabled = False
        self._identities: dict[str, dict] = {}
        self._source_refs: list[tuple] = []
        self._probes: dict[str, dict] = {}
        self._observations: list[tuple] = []
        self._decisions: dict[str, dict] = {}
        self._probe_id_by_cid: dict[str, str] = {}
        self.scan_digest: str | None = None

    def _safe_exec(self, label: str, fn):
        if self._disabled:
            return None
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 - telemetry must NEVER break pipeline
            self._disabled = True
            log.warning("telemetry recorder disabled at %s: %s", label, type(exc).__name__)
            return None

    def register_proxy(self, proxy: dict, *, source_id: str = "", source_type: str = "subscription",
                       source_origin: str = "local_measured", upstream_exit_ip: str | None = None,
                       requires_front: bool | None = None) -> str:
        summary = safe_config_summary(proxy)
        cid = summary["config_id"]
        now = now_iso()
        self._identities.setdefault(cid, {**summary, "first_seen_at": now, "last_seen_at": now})
        if source_id:
            alias = str(proxy.get("name", ""))[:256]
            self._source_refs.append((
                self.run_id, cid, str(source_id)[:64], source_type, source_origin,
                alias, upstream_exit_ip if source_origin == "upstream_mcii" else None, now,
                _bool_int(requires_front),
            ))
        return cid

    def record_source_refs(self, sources: list[tuple[str, list[dict]]], source_meta: dict[str, dict] | None = None,
                           *, front_required: set[tuple[str, str]] | None = None):
        meta = source_meta or {}
        for source_id, proxies in sources:
            info = meta.get(source_id, {})
            s_type = info.get("source_type", "subscription")
            s_origin = info.get("source_origin", "local_measured")
            for p in proxies:
                up_ip = p.get("exit_ip") if s_origin == "upstream_mcii" else None
                requires_front = (source_id, dedup_key(p)) in front_required if front_required is not None else None
                self.register_proxy(p, source_id=source_id, source_type=s_type,
                                    source_origin=s_origin, upstream_exit_ip=up_ip, requires_front=requires_front)

    def _group_fields(self, proxy: dict, exit_group_key: str | None) -> dict:
        group = entry_route_group(proxy).encode("utf-8")
        entry_id = hashlib.blake2b(group, key=self._entry_key, digest_size=16).hexdigest()
        if exit_group_key and exit_group_key.count("|") >= 2:
            # entry_subnet keys also contain the raw network or domain.
            protocol, exit_ip, _ = exit_group_key.split("|", 2)
            exit_group_key = f"{protocol}|{exit_ip}|{entry_id}"
        return {"entry_group_id": entry_id, "exit_group_key": exit_group_key}

    def record_rejection(self, proxy: dict, stage: str, reason: str = "", *,
                         record: dict | None = None, exit_group_key: str | None = None,
                         standby_rank: int | None = None, winner_config_id: str | None = None,
                         tie_break_basis: str | None = None, front_config_id: str | None = None):
        summary = safe_config_summary(proxy)
        cid = summary["config_id"]
        now = now_iso()
        self._identities.setdefault(cid, {**summary, "first_seen_at": now, "last_seen_at": now})
        rec = record or {}
        exit_ip = rec.get("exit_ip") if isinstance(rec.get("exit_ip"), str) else None
        raw_score = rec.get("score")
        score = int(raw_score) if type(raw_score) is int and 0 <= raw_score <= 100 else None
        self._decisions[cid] = {
            "run_id": self.run_id,
            "config_id": cid,
            "probe_id": self._probe_id_by_cid.get(cid),
            "display_name": str(proxy.get("name", ""))[:256],
            "protocol": summary["protocol"],
            "exit_ip": exit_ip,
            "ip_family": ip_family_of(exit_ip),
            "exit_status": _compute_exit_status(rec),
            "country_code": rec.get("country") if isinstance(rec.get("country"), str) else None,
            "purity_score": score,
            "purity_source": str(rec.get("score_source") or "none") if score is not None else "none",
            "score_rate_limited": int(score_rate_limited(rec)),
            "attr_status": "disabled" if self.mode == "exit_only" else rec.get("attr_status"),
            "is_residential": _bool_int(rec.get("is_residential")),
            "is_broadcast": _bool_int(rec.get("is_broadcast")),
            "asn": rec.get("asn") if type(rec.get("asn")) is int and rec.get("asn") > 0 else None,
            "as_organization": str(rec.get("as_organization"))[:128] if rec.get("as_organization") else None,
            "network_source": rec.get("network_source"),
            "attr_checked_at": rec.get("attr_checked_at"),
            "attr_expires_at": rec.get("attr_expires_at"),
            "attr_error_reason": str(rec.get("attr_error_reason"))[:128] if rec.get("attr_error_reason") else None,
            **self._group_fields(proxy, exit_group_key),
            "decision_role": "standby" if stage == "exit_dedup" else "rejected",
            "standby_rank": standby_rank,
            "winner_config_id": winner_config_id,
            "reject_stage": stage,
            "reject_reason": str(rec["exit_error"] if stage == "fixed_exit" and rec.get("exit_local_only")
                                 else reason or stage)[:256],
            "tie_break_basis": tie_break_basis,
            "front_config_id": front_config_id,
            "assigned_groups": "[]",
        }

    def record_probe(self, proxy: dict, record: dict, *, front_chain_cids: list[str] | None = None,
                     core_version: str | None = None):
        summary = safe_config_summary(proxy)
        cid = summary["config_id"]
        now = now_iso()
        self._identities.setdefault(cid, {**summary, "first_seen_at": now, "last_seen_at": now})
        front_chain = list(front_chain_cids or [])
        ch_id = chain_id_for(cid, front_chain)
        probe_id = hashlib.sha256(f"{self.run_id}|{cid}|{ch_id}".encode("utf-8")).hexdigest()[:32]
        self._probe_id_by_cid[cid] = probe_id
        exit_ip = record.get("exit_ip") if isinstance(record.get("exit_ip"), str) else None
        delay = record.get("delay_ms")
        delay_int = int(round(delay)) if isinstance(delay, (int, float)) and delay > 0 else None
        elapsed = record.get("exit_elapsed_ms")
        elapsed_flt = float(elapsed) if isinstance(elapsed, (int, float)) and elapsed >= 0 else None
        self._probes[probe_id] = {
            "probe_id": probe_id,
            "run_id": self.run_id,
            "config_id": cid,
            "chain_id": ch_id,
            "front_chain_json": json.dumps(front_chain),
            "core_version": core_version,
            "ip_family": ip_family_of(exit_ip),
            "exit_only": 1 if record.get("exit_only") else 0,
            "connectivity_skipped": 1 if record.get("connectivity_skipped") else 0,
            "targets_json": json.dumps(record.get("connectivity_targets", []), ensure_ascii=False),
            "attempts": int(record.get("connectivity_attempts") or 0),
            "successes": int(record.get("connectivity_successes") or 0),
            "delay_ms": delay_int,
            "exit_elapsed_ms": elapsed_flt,
            "connected": 1 if record.get("connected") else 0,
            "error_reason": str(record.get("connectivity_error") or
                                (record.get("exit_local_only") and record.get("exit_error")) or
                                record.get("exit_rejection") or "")[:256] or None,
        }
        # Capture site observations (prefers snapshot preserved by ExitHistory.verify())
        wrote_obs = False
        obs_snapshot = record.get("exit_observations")
        if isinstance(obs_snapshot, list) and obs_snapshot:
            for item in obs_snapshot:
                if not isinstance(item, dict) or not item.get("site_url"):
                    continue
                wrote_obs = True
                obs_ip = item.get("observed_ip") if isinstance(item.get("observed_ip"), str) else None
                self._observations.append((
                    self.run_id, probe_id, str(item["site_url"])[:256],
                    source_group_for_url(str(item["site_url"])),
                    int(item.get("round_no", 0) or 0), obs_ip, ip_family_of(obs_ip),
                    str(item.get("status") or "ok"),
                    str(item["error_detail"])[:128] if item.get("error_detail") else None,
                    now,
                ))
        if not wrote_obs:
            ip_sites = record.get("exit_ip_sites") or {}
            if isinstance(ip_sites, dict):
                for obs_ip, urls in ip_sites.items():
                    if not isinstance(obs_ip, str) or not isinstance(urls, list):
                        continue
                    for url in urls:
                        wrote_obs = True
                        self._observations.append((
                            self.run_id, probe_id, str(url)[:256], source_group_for_url(str(url)),
                            0, obs_ip, ip_family_of(obs_ip), "ok", None, now,
                        ))
        if not wrote_obs:
            obs_ips = record.get("observed_ips") or ([exit_ip] if exit_ip else [])
            for obs_ip in obs_ips:
                if isinstance(obs_ip, str) and obs_ip:
                    status = "ok" if not record.get("exit_rejection") else "invalid"
                    self._observations.append((
                        self.run_id, probe_id, "exit-verify", "primary_v4" if ":" not in obs_ip else "v6",
                        0, obs_ip, ip_family_of(obs_ip), status,
                        str(record.get("exit_rejection") or "")[:128] or None, now,
                    ))
        if record.get("purity_ip_mismatch"):
            self._observations.append((
                self.run_id, probe_id, "https://my.ippure.com/v1/info", "ippure",
                0, None, ip_family_of(exit_ip), "ip_mismatch", "IP 不匹配", now,
            ))

    def record_winner(self, proxy: dict, record: dict, *, assigned_groups: list[str] | None = None,
                      tie_meta: dict | None = None, front_config_id: str | None = None):
        summary = safe_config_summary(proxy)
        cid = summary["config_id"]
        now = now_iso()
        self._identities.setdefault(cid, {**summary, "first_seen_at": now, "last_seen_at": now})
        tm = tie_meta or {}
        exit_ip = record.get("exit_ip") if isinstance(record.get("exit_ip"), str) else None
        raw_score = record.get("score")
        score = int(raw_score) if type(raw_score) is int and 0 <= raw_score <= 100 else None
        self._decisions[cid] = {
            "run_id": self.run_id,
            "config_id": cid,
            "probe_id": self._probe_id_by_cid.get(cid),
            "display_name": str(proxy.get("name", ""))[:256],
            "protocol": summary["protocol"],
            "exit_ip": exit_ip,
            "ip_family": ip_family_of(exit_ip),
            "exit_status": _compute_exit_status(record),
            "country_code": record.get("country") if isinstance(record.get("country"), str) else None,
            "purity_score": score,
            "purity_source": str(record.get("score_source") or "none") if score is not None else "none",
            "score_rate_limited": int(score_rate_limited(record)),
            "attr_status": "disabled" if self.mode == "exit_only" else record.get("attr_status"),
            "is_residential": _bool_int(record.get("is_residential")),
            "is_broadcast": _bool_int(record.get("is_broadcast")),
            "asn": record.get("asn") if type(record.get("asn")) is int and record.get("asn") > 0 else None,
            "as_organization": str(record.get("as_organization"))[:128] if record.get("as_organization") else None,
            "network_source": record.get("network_source"),
            "attr_checked_at": record.get("attr_checked_at"),
            "attr_expires_at": record.get("attr_expires_at"),
            "attr_error_reason": str(record.get("attr_error_reason"))[:128] if record.get("attr_error_reason") else None,
            **self._group_fields(proxy, tm.get("exit_group_key")),
            "decision_role": "winner",
            "standby_rank": tm.get("standby_rank", 0),
            "winner_config_id": cid,
            "reject_stage": None,
            "reject_reason": None,
            "tie_break_basis": tm.get("tie_break_basis"),
            "front_config_id": front_config_id,
            "assigned_groups": json.dumps(assigned_groups or [], ensure_ascii=False),
        }

    def previous_winner_routes(self) -> dict[str, str | None]:
        """Read winners and their optional tested fronts from the same successful round."""
        if self._disabled or not self.db_path.exists():
            return {}
        try:
            conn = _connect(self.db_path)
            try:
                rows = conn.execute(
                    "SELECT config_id, front_config_id FROM publish_decisions "
                    "WHERE decision_role = 'winner' AND run_id = ("
                    "SELECT run_id FROM runs WHERE ok = 1 AND kind IN ('full', 'exit_only') "
                    "ORDER BY started_at DESC, rowid DESC LIMIT 1)"
                )
                return dict(rows)
            finally:
                conn.close()
        except (sqlite3.Error, OSError) as exc:
            log.warning("Cannot read previous winners: %s", type(exc).__name__)
            return {}

    def previous_winners(self) -> set[str]:
        return set(self.previous_winner_routes())

    def hot_check_ids(self, interval: int) -> set[str]:
        """Only a complete scan can start the next full-scan interval."""
        if not self.scan_digest or self._disabled:
            return set()
        try:
            if not self.db_path.exists():
                return set()
            conn = _connect(self.db_path)
            try:
                runs = conn.execute(
                    "SELECT run_id, finished_at, metrics_json, ok, early_finish FROM runs "
                    "WHERE kind IN ('full', 'exit_only') "
                    "ORDER BY started_at DESC, rowid DESC"
                )
                for run_id, finished, raw, ok, early_finish in runs:
                    metrics = json.loads(raw or "{}")
                    if not isinstance(metrics, dict):
                        return set()
                    # A failed hot check invalidates older baselines until a complete scan succeeds.
                    if metrics.get("hot_check") is True:
                        if not ok:
                            return set()
                        continue
                    if not ok or early_finish or metrics.get("partial_sources") is True:
                        continue
                    if metrics.get("scan_digest") != self.scan_digest:
                        return set()
                    end = datetime.fromisoformat(finished)
                    if end.tzinfo is None:
                        end = end.replace(tzinfo=CST)
                    if not 0 <= (datetime.now(CST) - end).total_seconds() < interval:
                        return set()
                    rows = conn.execute(
                        "SELECT config_id, front_config_id, decision_role FROM publish_decisions "
                        "WHERE run_id = ? AND decision_role IN ('winner', 'standby')", (run_id,)
                    ).fetchall()
                    if len(rows) != metrics.get("scan_decisions") or not any(r[2] == "winner" for r in rows):
                        return set()
                    return {cid for node, front, _ in rows for cid in (node, front) if cid is not None}
            finally:
                conn.close()
        except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError, RecursionError) as exc:
            log.warning("Cannot read full scan: %s", type(exc).__name__)
        return set()

    def flush(self, report: dict, *, ok: bool, publish_version: str | None = None) -> bool:
        def _write():
            conn = init_db(self.db_path)
            try:
                finished_at = report.get("finished_at") or now_iso()
                metrics = _sanitized_metrics(report)
                if report.get("sources_failed") or report.get("sources_cache_fallback"):
                    metrics["partial_sources"] = True
                if ok and self.scan_digest and not report.get("hot_check") and not report.get("early_finish"):
                    metrics["scan_digest"] = self.scan_digest
                    metrics["scan_decisions"] = sum(
                        d["decision_role"] in ("winner", "standby") for d in self._decisions.values())
                conn.execute(
                    """INSERT OR REPLACE INTO runs (
                        run_id, kind, mode, started_at, finished_at, ok, early_finish,
                        publish_version, policy_snapshot, metrics_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        self.run_id,
                        self.kind,
                        self.mode,
                        self.started_at,
                        finished_at,
                        1 if ok else 0,
                        1 if report.get("early_finish") else 0,
                        publish_version,
                        json.dumps(self.policy, ensure_ascii=False),
                        json.dumps(metrics, ensure_ascii=False),
                    ),
                )
                for ident in self._identities.values():
                    conn.execute(
                        """INSERT INTO config_identities (
                            config_id, exit_identity_id, protocol, norm_version,
                            server_masked, transport, diff_field_names, first_seen_at, last_seen_at
                        ) VALUES (?, ?, ?, 'conservative-v1', ?, ?, NULL, ?, ?)
                        ON CONFLICT(config_id) DO UPDATE SET
                            last_seen_at = excluded.last_seen_at,
                            server_masked = excluded.server_masked,
                            transport = COALESCE(excluded.transport, config_identities.transport)""",
                        (
                            ident["config_id"], ident["exit_identity_id"], ident["protocol"],
                            ident["server_masked"], ident["transport"],
                            ident["first_seen_at"], ident["last_seen_at"],
                        ),
                    )
                if self._source_refs:
                    conn.executemany(
                        """INSERT OR IGNORE INTO source_refs (
                            run_id, config_id, source_id, source_type, source_origin,
                            alias_name, upstream_exit_ip, imported_at, requires_front
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        self._source_refs,
                    )
                if self._probes:
                    conn.executemany(
                        """INSERT OR REPLACE INTO chain_probes (
                            probe_id, run_id, config_id, chain_id, front_chain_json,
                            core_version, ip_family, exit_only, connectivity_skipped, targets_json,
                            attempts, successes, delay_ms, exit_elapsed_ms, connected, error_reason
                        ) VALUES (
                            :probe_id, :run_id, :config_id, :chain_id, :front_chain_json,
                            :core_version, :ip_family, :exit_only, :connectivity_skipped, :targets_json,
                            :attempts, :successes, :delay_ms, :exit_elapsed_ms, :connected, :error_reason
                        )""",
                        list(self._probes.values()),
                    )
                if self._observations:
                    conn.executemany(
                        """INSERT INTO exit_observations (
                            run_id, probe_id, site_url, source_group, round_no,
                            observed_ip, ip_family, status, error_detail, observed_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        self._observations,
                    )
                if self._decisions:
                    conn.executemany(
                        """INSERT OR REPLACE INTO publish_decisions (
                            run_id, config_id, probe_id, display_name, protocol,
                            exit_ip, ip_family, exit_status, country_code,
                            purity_score, purity_source, score_rate_limited, attr_status,
                            is_residential, is_broadcast, asn, as_organization, network_source,
                            attr_checked_at, attr_expires_at, attr_error_reason,
                            exit_group_key, entry_group_id, decision_role, standby_rank,
                            winner_config_id, reject_stage, reject_reason,
                            tie_break_basis, front_config_id, assigned_groups
                        ) VALUES (
                            :run_id, :config_id, :probe_id, :display_name, :protocol,
                            :exit_ip, :ip_family, :exit_status, :country_code,
                            :purity_score, :purity_source, :score_rate_limited, :attr_status,
                            :is_residential, :is_broadcast, :asn, :as_organization, :network_source,
                            :attr_checked_at, :attr_expires_at, :attr_error_reason,
                            :exit_group_key, :entry_group_id, :decision_role, :standby_rank,
                            :winner_config_id, :reject_stage, :reject_reason,
                            :tie_break_basis, :front_config_id, :assigned_groups
                        )""",
                        list(self._decisions.values()),
                    )
                prune_old_runs(conn, self.keep_runs)
                conn.commit()
                return True
            finally:
                conn.close()

        return bool(self._safe_exec("flush", _write))


# -- Read-only query helpers for app/api_nodes.py -------------------------

def _resolve_run_id(conn: sqlite3.Connection, run_id: str) -> str | None:
    if run_id and run_id != "latest":
        row = conn.execute("SELECT run_id FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        return row["run_id"] if row else None
    row = conn.execute("SELECT run_id FROM runs ORDER BY started_at DESC, run_id DESC LIMIT 1").fetchone()
    return row["run_id"] if row else None


def list_runs(db_path: Path, limit: int = 20, kind: str = "") -> dict:
    if not db_path.exists():
        return {"items": []}
    safe_limit = max(1, min(int(limit), 100))
    conn = _connect(db_path)
    try:
        if kind:
            rows = conn.execute(
                "SELECT * FROM runs WHERE kind = ? ORDER BY started_at DESC, run_id DESC LIMIT ?",
                (kind, safe_limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM runs ORDER BY started_at DESC, run_id DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
        items = []
        for r in rows:
            try:
                metrics = json.loads(r["metrics_json"]) if r["metrics_json"] else {}
            except ValueError:
                metrics = {}
            items.append({
                "run_id": r["run_id"],
                "kind": r["kind"],
                "mode": r["mode"],
                "started_at": r["started_at"],
                "finished_at": r["finished_at"],
                "ok": bool(r["ok"]),
                "early_finish": bool(r["early_finish"]),
                "publish_version": r["publish_version"],
                "metrics": metrics,
            })
        return {"items": items}
    finally:
        conn.close()


def get_run_funnel(db_path: Path, run_id: str = "latest") -> dict | None:
    if not db_path.exists():
        return {"run_id": None, "mode": None, "stages": []} if run_id == "latest" else None
    conn = _connect(db_path)
    try:
        resolved = _resolve_run_id(conn, run_id)
        if not resolved:
            return {"run_id": None, "mode": None, "stages": []} if run_id == "latest" else None
        row = conn.execute("SELECT mode, metrics_json FROM runs WHERE run_id = ?", (resolved,)).fetchone()
        metrics = json.loads(row["metrics_json"]) if row and row["metrics_json"] else {}
        stages = []
        for stage, label, in_key, kept_key, rej_key in FUNNEL_STAGES:
            inp = metrics.get(in_key)
            kept = metrics.get(kept_key)
            rej = metrics.get(rej_key)
            if stage == "exit_history" and metrics.get("hot_check"):
                inp = metrics.get("hot_check_input")
            # Fallbacks for early_finish, connectivity disabled, or legacy metric keys
            if stage == "exit_history" and metrics.get("early_finish"):
                proto_kept = int(inp or 0)
                skipped = int(metrics.get("skipped_nodes") or 0)
                completed = int(metrics.get("completed_nodes") if metrics.get("completed_nodes") is not None else max(0, proto_kept - skipped))
                if skipped > 0:
                    stages.append({
                        "stage": "early_finish",
                        "label": "提前结束未检测",
                        "input": proto_kept,
                        "kept": completed,
                        "rejected": skipped,
                    })
                inp = completed
            if stage == "connectivity" and inp is None and kept is None and rej is None:
                continue
            if stage == "fixed_exit" and inp is None:
                inp = metrics.get("connectivity_kept")
                if inp is None:
                    inp = metrics.get("exit_history_kept")
            if stage == "renamed_filter" and inp is None:
                inp = metrics.get("purity_filter_kept")
            if stage == "chain_precheck":
                if inp is None and kept is None and rej is None:
                    continue
                if inp is None:
                    inp = metrics.get("renamed_keyword_kept")
            if stage == "exit_dedup" and inp is None:
                inp = metrics.get("renamed_keyword_kept")
            if stage == "chain_filter" and inp is not None and kept is not None:
                rej = max(0, int(inp) - int(kept))
            if inp is None and kept is None and rej is None:
                continue
            inp_n = int(inp or 0)
            rej_n = int(rej or 0)
            kept_n = int(kept) if kept is not None else max(0, inp_n - rej_n)
            stages.append({
                "stage": stage,
                "label": label,
                "input": inp_n,
                "kept": kept_n,
                "rejected": rej_n,
            })
        return {"run_id": resolved, "mode": row["mode"] if row else None, "stages": stages}
    finally:
        conn.close()


def _source_summary(conn: sqlite3.Connection, run_id: str, config_id: str) -> tuple[int, bool]:
    rows = conn.execute(
        "SELECT source_id, source_origin FROM source_refs WHERE run_id = ? AND config_id = ?",
        (run_id, config_id),
    ).fetchall()
    distinct_sources = {r["source_id"] for r in rows}
    has_mcii = any(r["source_origin"] == "upstream_mcii" for r in rows)
    return len(distinct_sources), has_mcii


# Earlier runs cleared the mismatch status along with the rejected IPPure data.
# Recover it only from the same probe, including when filtering before pagination.
_NODE_DECISIONS = """(
    SELECT p.*, p.run_id AS evidence_run_id, COALESCE(p.attr_status, (
        SELECT o.status FROM exit_observations o
        WHERE o.run_id = p.run_id AND o.probe_id = p.probe_id
          AND o.source_group = 'ippure' AND o.status = 'ip_mismatch'
        LIMIT 1
    )) AS evidence_status
    FROM publish_decisions p
)"""


def _node_decisions(conn: sqlite3.Connection, kind: str) -> str:
    """Reapplying scores updates the publication without probing the routes again."""
    if kind != "reapply":
        return _NODE_DECISIONS

    # Older databases can be read before the first post-upgrade migration.
    columns = {row[1] for row in conn.execute("PRAGMA table_info(publish_decisions)")}
    fields = ("probe_id", "country_code", "is_residential", "is_broadcast", "asn", "as_organization",
              "attr_checked_at", "attr_expires_at", "attr_error_reason", "network_source")
    evidence = ", ".join(f"COALESCE(m.{key}, p.{key}) AS {key}" for key in fields if key in columns)

    # Pick the preceding successful scan first. Never search farther back for a matching IP.
    return f"""(
        SELECT p.run_id, p.config_id, p.display_name, p.protocol, p.exit_ip, p.ip_family,
               p.purity_score, p.purity_source, p.assigned_groups, p.decision_role, p.standby_rank,
               p.winner_config_id, p.reject_stage, p.reject_reason, p.tie_break_basis,
               p.front_config_id, p.exit_group_key,
               COALESCE(m.run_id, p.run_id) AS evidence_run_id,
               COALESCE(m.evidence_status, p.evidence_status) AS evidence_status,
               CASE WHEN m.run_id IS NOT NULL THEN m.exit_status
                    WHEN p.probe_id IS NULL THEN 'not_probed' ELSE p.exit_status END AS exit_status,
               {evidence}
        FROM {_NODE_DECISIONS} p
        JOIN runs r ON r.run_id = p.run_id
        LEFT JOIN {_NODE_DECISIONS} m
          ON m.run_id = (
              SELECT run_id FROM runs
              WHERE ok = 1 AND kind IN ('full', 'exit_only') AND rowid < r.rowid
                AND started_at <= r.started_at
              ORDER BY started_at DESC, rowid DESC LIMIT 1
          )
         AND p.probe_id IS NULL AND p.attr_status IS NULL AND r.mode != 'exit_only'
         AND m.decision_role = 'winner' AND m.config_id = p.config_id
         AND m.front_config_id IS p.front_config_id AND m.exit_ip = p.exit_ip
    )"""


_ROLE_CONDITIONS = {
    "winner": "d.decision_role = 'winner'",
    "standby": "d.decision_role = 'standby'",
    "rejected": "d.decision_role = 'rejected'",
    "ip_mismatch": "d.evidence_status = 'ip_mismatch'",
    "attr_incomplete": "(d.evidence_status IS NULL OR d.evidence_status IN ('partial', 'failed', 'expired'))",
}


def query_nodes(
    db_path: Path,
    *,
    run_id: str = "latest",
    role: str = "all",
    reject_stage: str = "",
    attr_status: str = "",
    is_residential: str = "all",
    is_broadcast: str = "all",
    country: str = "",
    asn: int | None = None,
    score_min: int | None = None,
    score_max: int | None = None,
    unscored_only: bool = False,
    source_id: str = "",
    q: str = "",
    page: int = 1,
    size: int = 50,
) -> dict:
    safe_page = max(1, int(page))
    safe_size = max(1, min(int(size), 100))
    empty = {
        "run_id": None, "mode": None, "total": 0, "page": safe_page, "size": safe_size,
        "facets": {
            "by_role": {"all": 0, "winner": 0, "standby": 0, "rejected": 0, "ip_mismatch": 0, "attr_incomplete": 0},
            "by_attr_status": {},
            "by_source": [],
            "countries": [],
        },
        "items": [],
    }
    if not db_path.exists():
        return empty
    conn = _connect(db_path)
    try:
        resolved = _resolve_run_id(conn, run_id)
        if not resolved:
            return empty
        run_row = conn.execute("SELECT mode, kind FROM runs WHERE run_id = ?", (resolved,)).fetchone()
        mode = run_row["mode"] if run_row else None
        decisions = _node_decisions(conn, run_row["kind"] if run_row else "")

        attr_rows = conn.execute(
            "SELECT COALESCE(evidence_status, 'unknown') AS st, COUNT(*) AS cnt "
            f"FROM {decisions} WHERE run_id = ? GROUP BY st",
            (resolved,),
        ).fetchall()
        by_attr_status = {r["st"]: r["cnt"] for r in attr_rows}
        country_rows = conn.execute(
            "SELECT COALESCE(country_code, 'unknown') AS cc, COUNT(*) AS cnt "
            f"FROM {decisions} WHERE run_id = ? GROUP BY cc ORDER BY cnt DESC, cc ASC",
            (resolved,),
        ).fetchall()
        countries = [{"code": r["cc"], "count": r["cnt"]} for r in country_rows]

        clauses = ["d.run_id = ?"]
        params: list[Any] = [resolved]

        if reject_stage:
            clauses.append("d.reject_stage = ?")
            params.append(reject_stage)
        if attr_status:
            clauses.append("d.evidence_status = ?")
            params.append(attr_status)
        for col, val in (("d.is_residential", is_residential), ("d.is_broadcast", is_broadcast)):
            if val == "true":
                clauses.append(f"{col} = 1")
            elif val == "false":
                clauses.append(f"{col} = 0")
            elif val == "unknown":
                clauses.append(f"{col} IS NULL")
        if country:
            if country.lower() == "unknown":
                clauses.append("d.country_code IS NULL")
            else:
                clauses.append("d.country_code = ?")
                params.append(country.upper())
        if asn is not None:
            clauses.append("d.asn = ?")
            params.append(int(asn))
        if unscored_only:
            clauses.append("d.purity_score IS NULL")
        else:
            if score_min is not None:
                clauses.append("d.purity_score >= ?")
                params.append(int(score_min))
            if score_max is not None:
                clauses.append("d.purity_score <= ?")
                params.append(int(score_max))
        if q and q.strip():
            like = f"%{q.strip()}%"
            clauses.append(
                "(d.display_name LIKE ? OR d.exit_ip LIKE ? OR d.protocol LIKE ? OR d.config_id LIKE ? OR d.as_organization LIKE ? OR ci.server_masked LIKE ?)"
            )
            params.extend([like] * 6)

        # Count each configuration once per source, even with multiple aliases.
        counts = ", ".join(f"COUNT(DISTINCT CASE WHEN {condition} THEN d.config_id END) AS {key}"
                           for key, condition in _ROLE_CONDITIONS.items())
        base = f"{decisions} d LEFT JOIN config_identities ci ON ci.config_id = d.config_id"
        by_source = [dict(row) for row in conn.execute(
            f"""SELECT sr.source_id, COUNT(DISTINCT d.config_id) AS 'all', {counts}
                FROM {base}
                JOIN source_refs sr ON sr.run_id = d.evidence_run_id AND sr.config_id = d.config_id
                WHERE {" AND ".join(clauses)}
                GROUP BY sr.source_id ORDER BY COUNT(DISTINCT d.config_id) DESC, sr.source_id""",
            params,
        )]
        if source_id:
            clauses.append(
                "EXISTS (SELECT 1 FROM source_refs sr WHERE sr.run_id = d.evidence_run_id AND sr.config_id = d.config_id AND sr.source_id = ?)"
            )
            params.append(source_id)
        by_role = dict(conn.execute(
            f"""SELECT COUNT(*) AS 'all', {counts} FROM {base} WHERE {" AND ".join(clauses)}""",
            params,
        ).fetchone())
        total = by_role.get(role, by_role["all"])
        if role in _ROLE_CONDITIONS:
            clauses.append(_ROLE_CONDITIONS[role])
        where = " AND ".join(clauses)

        offset = (safe_page - 1) * safe_size
        rows = conn.execute(
            f"""SELECT d.*, ci.server_masked, cp.delay_ms,
                       CASE WHEN cp.exit_only = 0 AND cp.connectivity_skipped = 0 AND cp.attempts > 0
                            THEN cp.connected END AS connectivity_passed,
                       (SELECT COUNT(DISTINCT sr.source_id) FROM source_refs sr
                        WHERE sr.run_id = d.evidence_run_id AND sr.config_id = d.config_id) AS source_count,
                       (SELECT MAX(CASE WHEN sr.source_origin = 'upstream_mcii' THEN 1 ELSE 0 END)
                        FROM source_refs sr WHERE sr.run_id = d.evidence_run_id AND sr.config_id = d.config_id) AS has_mcii
                FROM {base}
                LEFT JOIN chain_probes cp ON cp.probe_id = d.probe_id
                WHERE {where}
                ORDER BY
                    CASE d.decision_role WHEN 'winner' THEN 0 WHEN 'standby' THEN 1 ELSE 2 END,
                    CASE WHEN d.purity_score IS NULL THEN 1 ELSE 0 END,
                    COALESCE(d.purity_score, 999) ASC,
                    d.display_name ASC
                LIMIT ? OFFSET ?""",
            [*params, safe_size, offset],
        ).fetchall()

        items = []
        for r in rows:
            try:
                groups = json.loads(r["assigned_groups"]) if r["assigned_groups"] else []
            except ValueError:
                groups = []
            items.append({
                "config_id": r["config_id"],
                "display_name": r["display_name"],
                "protocol": r["protocol"],
                "server_masked": r["server_masked"] or "",
                "delay_ms": r["delay_ms"],
                "connectivity_passed": _int_bool(r["connectivity_passed"]),
                "exit_ip": r["exit_ip"],
                "ip_family": r["ip_family"],
                "exit_status": r["exit_status"],
                "country_code": r["country_code"],
                "purity_score": r["purity_score"],
                "purity_source": r["purity_source"],
                "attr_status": r["evidence_status"],
                "is_residential": _int_bool(r["is_residential"]),
                "is_broadcast": _int_bool(r["is_broadcast"]),
                "asn": r["asn"],
                "as_organization": r["as_organization"],
                "network_source": r["network_source"] if "network_source" in r.keys() else None,
                "decision_role": r["decision_role"],
                "standby_rank": r["standby_rank"],
                "reject_stage": r["reject_stage"],
                "reject_reason": r["reject_reason"],
                "tie_break_basis": r["tie_break_basis"],
                "assigned_groups": groups,
                "source_count": int(r["source_count"] or 0),
                "has_mcii_source": bool(r["has_mcii"]),
            })
        return {
            "run_id": resolved,
            "mode": mode,
            "total": int(total),
            "page": safe_page,
            "size": safe_size,
            "facets": {
                "by_role": by_role,
                "by_source": by_source,
                "by_attr_status": by_attr_status,
                "countries": countries,
            },
            "items": items,
        }
    finally:
        conn.close()


def get_node_detail(db_path: Path, config_id: str, *, run_id: str = "latest",
                    default_threshold: int = 15) -> dict | None:
    if not db_path.exists():
        return None
    conn = _connect(db_path)
    try:
        resolved = _resolve_run_id(conn, run_id)
        if not resolved:
            return None
        run_row = conn.execute("SELECT mode, kind, policy_snapshot FROM runs WHERE run_id = ?", (resolved,)).fetchone()
        mode = run_row["mode"] if run_row else None
        decisions = _node_decisions(conn, run_row["kind"] if run_row else "")
        policy = json.loads(run_row["policy_snapshot"]) if run_row and run_row["policy_snapshot"] else {}
        threshold = policy.get("purity_threshold", default_threshold)

        row = conn.execute(
            f"""SELECT d.*, ci.exit_identity_id, ci.server_masked, ci.transport, ci.norm_version,
                      evidence.started_at AS evidence_started_at
               FROM {decisions} d
               JOIN runs evidence ON evidence.run_id = d.evidence_run_id
               LEFT JOIN config_identities ci ON ci.config_id = d.config_id
               WHERE d.run_id = ? AND d.config_id = ?""",
            (resolved, config_id),
        ).fetchone()
        if not row:
            return None

        try:
            assigned_groups = json.loads(row["assigned_groups"]) if row["assigned_groups"] else []
        except ValueError:
            assigned_groups = []

        probe_dict = None
        observations = []
        if row["probe_id"]:
            pr = conn.execute(
                "SELECT * FROM chain_probes WHERE probe_id = ?", (row["probe_id"],)
            ).fetchone()
            if pr:
                try:
                    front_chain = json.loads(pr["front_chain_json"]) if pr["front_chain_json"] else []
                except ValueError:
                    front_chain = []
                probe_dict = {
                    "probe_id": pr["probe_id"],
                    "chain_id": pr["chain_id"],
                    "front_chain": front_chain,
                    "front_config_id": row["front_config_id"],
                    "core_version": pr["core_version"],
                    "ip_family": pr["ip_family"],
                    "exit_only": bool(pr["exit_only"]),
                    "connectivity_skipped": bool(pr["connectivity_skipped"]),
                    "targets": json.loads(pr["targets_json"] or "[]") if "targets_json" in pr.keys() else [],
                    "attempts": pr["attempts"],
                    "successes": pr["successes"],
                    "delay_ms": pr["delay_ms"],
                    "exit_elapsed_ms": pr["exit_elapsed_ms"],
                    "connected": bool(pr["connected"]),
                    "error_reason": pr["error_reason"],
                }
            obs_rows = conn.execute(
                "SELECT site_url, source_group, round_no, observed_ip, ip_family, status, error_detail, observed_at "
                "FROM exit_observations WHERE run_id = ? AND probe_id = ? ORDER BY id ASC",
                (row["evidence_run_id"], row["probe_id"]),
            ).fetchall()
            observations = [dict(o) for o in obs_rows]

        peers = []
        if row["exit_group_key"]:
            peer_rows = conn.execute(
                f"""SELECT d.config_id, d.display_name, d.decision_role, d.standby_rank,
                          d.tie_break_basis, d.purity_score, d.reject_reason,
                          p.attempts, p.successes, p.delay_ms, p.exit_elapsed_ms
                   FROM {decisions} d
                   LEFT JOIN chain_probes p ON p.probe_id = d.probe_id
                   WHERE d.run_id = ? AND d.exit_group_key = ?
                   ORDER BY COALESCE(d.standby_rank, 999) ASC, d.display_name ASC""",
                (resolved, row["exit_group_key"]),
            ).fetchall()
            peers = [dict(p) for p in peer_rows]

        # Detail can be read before the first post-upgrade flush migrates the database.
        role_column = "requires_front" if "requires_front" in {
            col[1] for col in conn.execute("PRAGMA table_info(source_refs)")
        } else "NULL AS requires_front"
        src_rows = conn.execute(
            f"""SELECT source_id, source_type, source_origin, alias_name, upstream_exit_ip, imported_at, {role_column}
               FROM source_refs WHERE run_id = ? AND config_id = ? ORDER BY imported_at ASC""",
            (row["evidence_run_id"], config_id),
        ).fetchall()
        sources = [dict(s, requires_front=_int_bool(s["requires_front"])) for s in src_rows]

        row_keys = set(row.keys())
        attr_checked_at = row["attr_checked_at"] if "attr_checked_at" in row_keys else None
        attr_expires_at = row["attr_expires_at"] if "attr_expires_at" in row_keys else None
        attr_error_reason = row["attr_error_reason"] if "attr_error_reason" in row_keys else None

        return {
            "run_id": resolved,
            "mode": mode,
            "evidence_started_at": row["evidence_started_at"] if row["evidence_run_id"] != resolved else None,
            "node": {
                "config_id": row["config_id"],
                "exit_identity_id": row["exit_identity_id"],
                "display_name": row["display_name"],
                "protocol": row["protocol"],
                "server_masked": row["server_masked"] or "",
                "transport": row["transport"],
                "decision_role": row["decision_role"],
                "standby_rank": row["standby_rank"],
                "winner_config_id": row["winner_config_id"],
                "reject_stage": row["reject_stage"],
                "reject_reason": row["reject_reason"],
                "tie_break_basis": row["tie_break_basis"],
                "front_config_id": row["front_config_id"],
                "assigned_groups": assigned_groups,
            },
            "exit": {
                "exit_ip": row["exit_ip"],
                "ip_family": row["ip_family"],
                "exit_status": row["exit_status"],
                "exit_group_key": row["exit_group_key"],
                "observations": observations,
            },
            "purity": {
                "fraud_score": row["purity_score"],
                "source": row["purity_source"],
                "in_low_purity_group": "🎯 纯净优选" in assigned_groups,
                "threshold": threshold,
            },
            "attributes": {
                "source": "ippure" if row["evidence_status"] not in (None, "disabled") else None,
                "status": row["evidence_status"],
                "is_residential": _int_bool(row["is_residential"]),
                "is_broadcast": _int_bool(row["is_broadcast"]),
                "asn": row["asn"],
                "as_organization": row["as_organization"],
                "network_source": row["network_source"] if "network_source" in row_keys else None,
                "country_code": row["country_code"],
                "checked_at": attr_checked_at,
                "expires_at": attr_expires_at,
                "error_reason": attr_error_reason,
            },
            "probe": probe_dict,
            "group_peers": peers,
            "sources": sources,
        }
    finally:
        conn.close()
