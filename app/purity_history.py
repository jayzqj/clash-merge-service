"""Verified node history and exact-exit IPPure score fallback.

Keys hash the full connection identity, so renames keep history but
changed credentials do not. No proxy credentials are stored here.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
from functools import lru_cache
from pathlib import Path

import yaml

from app import score_cache
from app.merge import dedup_key
from app.ippure import CF_SCORE_METHOD
from app.names import SCORE_PREFIX, parse_score, valid_country_code
from app.score_cache import IG_SCORE_METHOD, METRICS, changing_ip_scores, list_ip_scores, normalized_ip, valid_score

log = logging.getLogger(__name__)


def _key(proxy: dict) -> str:
    return hashlib.sha256(dedup_key(proxy).encode("utf-8")).hexdigest()


def score_rate_limited(rec: dict) -> bool:
    """Whether the verified node qualifies for rate-limit fallback."""
    if (not rec.get("connected") or rec.get("exit_rejection") or rec.get("exit_local_only")
            or rec.get("exit_unverified") or rec.get("purity_ip_mismatch") or rec.get("purity_mismatch_ip")):
        return False
    cooldown = rec.get("score_cooldown")
    if rec.get("rate_limited") is True or (isinstance(cooldown, dict) and cooldown.get("rate_limited") is True):
        return True
    # Older probes may only carry the individual request failures.
    return any(
        isinstance(failure, dict) and failure.get("source") == "评分接口"
        and (failure.get("status") == 429 or "Cloudflare 验证页" in failure.get("reason", ""))
        and (not failure.get("exit_ip") or normalized_ip(failure["exit_ip"]) == normalized_ip(rec.get("exit_ip")))
        for failure in rec.get("score_failures") or []
    )


def _valid_score(score) -> bool:
    return type(score) is int and 0 <= score <= 100


def _exit_hash(ip: str) -> str:
    return hashlib.sha256(ip.encode()).hexdigest()


def _replace_history(path: Path, content: bytes) -> None:
    tmp = path.with_suffix(".json.tmp")
    try:
        tmp.write_bytes(content)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


@lru_cache(maxsize=1)
def _published_names(path: Path, modified_ns: int) -> dict:
    doc = yaml.load(path.read_bytes(), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    return {_key(proxy): proxy["name"] for proxy in doc.get("proxies", [])
            if isinstance(proxy, dict) and isinstance(proxy.get("name"), str)}


def score_page(cfg, query: str, page: int, size: int, country="", comparison="lt", threshold=None) -> dict:
    rows = list_ip_scores(cfg.path.parent)
    by_hash = {_exit_hash(row["ip"]): row for row in rows}
    subscriptions = {item["id"]: item.get("name") or "未命名" for item in cfg.subscriptions if item.get("id")}
    for row in rows:
        row["sources"] = []
    published = None
    history = load_history(cfg) if rows and (cfg.path.parent / "purity_history.json").exists() else {}
    for key, entry in history.items():
        row = by_hash.get(entry.get("exit_hash"))
        if not row:
            continue
        if not row.get("country"):
            row["country"] = valid_country_code(entry.get("country"))
        for source_id in entry.get("source_ids", []):
            source = subscriptions.get(source_id)
            if source and source not in row["sources"]:
                row["sources"].append(source)
        name = entry.get("name")
        if not name:
            if published is None:
                try:
                    path = Path(cfg.output_path)
                    published = _published_names(path, path.stat().st_mtime_ns)
                except (OSError, ValueError, TypeError, AttributeError, yaml.YAMLError):
                    published = {}
            name = published.get(key)
        if isinstance(name, str) and name:
            row["names"].append(name)
    countries = sorted({row.get("country") or "unknown" for row in rows})
    if country:
        rows = [row for row in rows if (row.get("country") or "unknown") == country]
    if threshold is not None:
        rows = [row for row in rows if "score" in row and
                (row["score"] < threshold if comparison == "lt" else row["score"] > threshold)]
    term = (normalized_ip(query) or query.strip()).casefold()
    if term:
        rows = [row for row in rows if any(term in str(value).casefold() for value in
                (row["ip"], row.get("country") or "", *row["sources"], *row["names"],
                 *(row.get(key, "") for key in METRICS)))]
    rows.sort(key=lambda row: row.get("score", 101))
    page = min(page, max(1, (len(rows) + size - 1) // size))
    return {"items": rows[(page - 1) * size:page * size], "total": len(rows), "page": page,
            "countries": countries}


def clear_score_cache(cfg, ip: str | None) -> dict:
    return change_score_cache(cfg, ip)


def change_score_cache(cfg, ip: str | None, scores=None, create=False) -> dict:
    """Clear both fallback sources under the round lock. An empty file must contain {} to prevent YAML recovery."""
    path = cfg.path.parent / "purity_history.json"
    try:
        original = path.read_bytes()
    except FileNotFoundError:
        original = None
    try:
        history = json.loads(original) if original is not None else {}
        if not isinstance(history, dict):
            raise ValueError("invalid history")
    except ValueError:
        if ip is not None:
            raise
        history = {}
    if ip is None:
        remaining = {}
    else:
        target = _exit_hash(ip)
        remaining = {key: entry for key, entry in history.items()
                     if not isinstance(entry, dict) or entry.get("exit_hash") != target}
    removed = len(history) - len(remaining)
    if scores is not None:
        for key in history.keys() - remaining.keys():
            entry = history[key]
            for field, value in scores.items():
                metric, _, _, method = METRICS[field]
                if entry.get(field) != value:
                    entry.pop(metric + "_measured_at", None)
                if value is None:
                    entry.pop(field, None)
                    entry.pop(metric + "_method", None)
                else:
                    entry[field] = value
                    if field != "score":
                        entry[metric + "_method"] = method
            remaining[key] = entry
    replaced = False
    try:
        with changing_ip_scores(path.parent, ip, scores, create) as cleared:
            if ip is None or removed:
                _replace_history(path, json.dumps(remaining, ensure_ascii=False, indent=2).encode())
                replaced = True
    except sqlite3.Error:
        if replaced:
            if original is None:
                path.unlink(missing_ok=True)
            else:
                _replace_history(path, original)
        raise
    return {} if scores is not None else {"cleared": cleared, "history_cleared": removed}


def load_history(cfg) -> dict:
    path = cfg.path.parent / "purity_history.json"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("invalid history")
        history = {}
        for key, value in raw.items():
            if not isinstance(value, dict):
                continue
            entry = dict(value)
            # Stage 1: CF/IG scores are retired from the main flow; ignore legacy fields.
            entry.pop("cf_score", None)
            entry.pop("cf_method", None)
            entry.pop("cf_measured_at", None)
            entry.pop("ig_score", None)
            entry.pop("ig_method", None)
            entry.pop("ig_measured_at", None)
            if valid_score("score", entry.get("score")):
                history[key] = entry
        return history
    except FileNotFoundError:
        # Published names alone cannot establish when a score was measured.
        return {}
    except (OSError, ValueError):
        log.warning("purity history unavailable; using current measurements only")
        return {}


def _scores_by_exit(cfg) -> tuple[dict, dict]:
    """Keep expired scores separate so only a known exit can use them after a refresh fails."""
    fresh, expired = {}, {}
    allow_expired = cfg.data.get("purity_enabled", True) and cfg.data.get("purity_attr_mode") != "exit_only"
    for row in list_ip_scores(cfg.path.parent):
        age = score_cache.score_age(row["updated"])
        if "score" not in row or age is None:
            continue
        if age < score_cache.SCORE_TTL:
            fresh[_exit_hash(row["ip"])] = row
        elif allow_expired:
            expired[_exit_hash(row["ip"])] = row
    return fresh, expired


def _cached_result(row: dict, source: str) -> dict:
    return {"score": row["score"], "score_source": source, "measured": False,
            "purity_measured_at": row["updated"]}


def published_scores(cfg, proxies):
    """Read validated node history without changing scores or measurement dates."""
    history = load_history(cfg)
    fresh, expired = _scores_by_exit(cfg)
    results = {}
    for proxy in proxies:
        name = proxy.get("name", "")
        ip = normalized_ip(name.rpartition(" ")[2])
        entry = history.get(_key(proxy), {})
        exit_hash = _exit_hash(ip) if ip else None
        if ip and entry.get("exit_hash") != exit_hash:
            entry = {}
        prefix = SCORE_PREFIX.match(name)
        if exit_hash in fresh:
            record = _cached_result(fresh[exit_hash], "daily")
            country = valid_country_code(fresh[exit_hash].get("country") or entry.get("country"))
            if country:
                record["country"] = country
        elif score_cache.score_fresh(entry.get("purity_measured_at")):
            record = dict(entry, score_source="history", measured=False)
        elif exit_hash in expired:
            record = _cached_result(expired[exit_hash], "expired_cache")
        elif prefix and prefix.group("ipquery"):
            record = {"score": parse_score(name), "score_source": "ipquery_fallback"}
        else:
            record = {}
        if ip:
            record["exit_ip"] = ip
        results[dedup_key(proxy)] = record
    return results


def apply_history(cfg, proxies: list[dict], purity: dict, source_ids=None) -> dict:
    """Attach cached scores without turning a failed check into a success."""
    if getattr(cfg, "purity_attr_mode", cfg.data.get("purity_attr_mode", "shadow")) == "exit_only":
        results = {k: dict(v) for k, v in purity.items()}
        for proxy in proxies:
            rec = results.setdefault(dedup_key(proxy), {"measured": False, "attempts": 0})
            rec.pop("cf_score", None)
            rec.pop("ig_score", None)
            rec["score"] = None
            rec["score_source"] = "none"
        return results
    purity_enabled = bool(cfg.data.get("purity_enabled", True))
    history = load_history(cfg)
    now = score_cache.now_cst().isoformat()
    fresh, expired = _scores_by_exit(cfg)
    results = {k: dict(v) for k, v in purity.items()}
    for proxy in proxies:
        key = dedup_key(proxy)
        rec = results.setdefault(key, {"measured": False, "attempts": 0})
        cached_key = _key(proxy)
        if rec.get("exit_unverified") or rec.get("exit_local_only") or rec.get("exit_rejection"):
            rec.update(score=None, score_source="none", measured=False)
            continue
        cached = history.get(cached_key, {})
        exit_ip = normalized_ip(rec.get("exit_ip"))
        exit_hash = _exit_hash(exit_ip) if exit_ip else None
        if exit_ip and cached.get("exit_hash") != exit_hash:
            cached = {"exit_hash": exit_hash}
        if rec.get("purity_ip_mismatch") or rec.get("purity_mismatch_ip"):
            # Discard the other IP's response. The verified exit can still have its own score.
            rec.update(score=None, score_source="none", measured=False)
            rec.pop("purity_measured_at", None)
            if not exit_ip:
                continue
        # Stage 1: maintain fraudScore Track A only (CF/IG retired from main flow).
        rec.pop("cf_score", None)
        rec.pop("ig_score", None)
        source = "score_source"
        if rec.get(source) == "ipquery_fallback":
            rec.update(score=None, score_source="none", measured=False)
        cached_score = fresh.get(exit_hash or cached.get("exit_hash"))
        if cached_score and not (rec.get("measured") and valid_score("score", rec.get("score"))):
            rec.update(_cached_result(cached_score, "daily" if purity_enabled and exit_ip else "history"))
        valid = valid_score("score", rec.get("score"))
        if valid and (rec.get("measured") or rec.get(source) in ("daily", "history")):
            if rec.get("measured"):
                rec[source] = "current"
            cached["score"] = rec["score"]
            if rec.get("purity_measured_at"):
                cached["purity_measured_at"] = rec["purity_measured_at"]
            elif rec.get("measured"):
                cached["purity_measured_at"] = now
        elif (valid_score("score", cached.get("score"))
              and score_cache.score_fresh(cached.get("purity_measured_at"))):
            rec.update(score=cached["score"], score_source="history", measured=False,
                       purity_measured_at=cached["purity_measured_at"])
        elif exit_hash in expired:
            rec.update(_cached_result(expired[exit_hash], "expired_cache"))
        else:
            rec.update(score=None, score_source="none", measured=False)
            if purity_enabled and score_rate_limited(rec):
                ipquery = rec.get("ipquery")
                if (isinstance(ipquery, dict)
                        and exit_ip
                        and normalized_ip(ipquery.get("ip")) == exit_ip
                        and _valid_score(ipquery.get("risk_score"))):
                    rec["score"] = ipquery["risk_score"]
                    rec[source] = "ipquery_fallback"
        if valid_score("score", cached.get("score")):
            if source_ids is not None:
                cached["source_ids"] = source_ids.get(key, [])
            if exit_ip:
                cached["name"] = str(proxy.get("name") or "")[:256]
                if country := valid_country_code(rec.get("country")):
                    cached["country"] = country
            history[cached_key] = cached
        else:
            history.pop(cached_key, None)
    path = cfg.path.parent / "purity_history.json"
    try:
        _replace_history(path, json.dumps(history, ensure_ascii=False, indent=2).encode())
    except OSError:
        log.warning("could not persist purity history")
    return results


def filter_by_purity(cfg, proxies: list[dict], purity: dict) -> tuple[list[dict], dict]:
    exit_only = getattr(cfg, "purity_attr_mode", cfg.data.get("purity_attr_mode", "shadow")) == "exit_only"
    enabled = bool(cfg.data.get("purity_filter_enabled", False)) and not exit_only
    threshold = cfg.data.get("purity_threshold", 15)
    keep_rate_limited = cfg.data.get("purity_enabled", True) and cfg.data.get("purity_keep_unscored_on_rate_limit", False)
    kept = proxies
    rate_limit_kept = 0
    if enabled:
        kept = []
        for p in proxies:
            rec = purity.get(dedup_key(p), {})
            if rec.get("connectivity_skipped") or (_valid_score(rec.get("score")) and rec["score"] <= threshold):
                kept.append(p)
            elif keep_rate_limited and rec.get("score") is None and score_rate_limited(rec):
                kept.append(p)
                rate_limit_kept += 1
    return kept, {"purity_filter_enabled": enabled,
                  "purity_threshold": threshold,
                  "purity_filter_input": len(proxies),
                  "purity_filter_kept": len(kept),
                  "purity_filter_excluded": len(proxies) - len(kept),
                  "purity_rate_limit_kept": rate_limit_kept}
