"""Single-Flight coordinator for IPPure dual-track probes.

Coordinates concurrent workers by exact ``(ip, ip_family, 'ippure')`` key:
- Never shares cache or merges probes across different IPs even in the same /24 or /64.
- Uses a per-key Event + lease timeout to prevent deadlocks if a leader hangs.
- Falls back to last valid score/attribute cache on 429/timeout/challenge.
- Emits auditable metrics aligned with the Wave 1/2 frontend contract:
  ``unique_exit_ips``, ``ippure_requests_total``, ``cache_hits``,
  ``coalesced_count``, ``rate_limited_count``.
"""
from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from typing import Callable

from app.attribute_store import ExitAttributeStore
from app.ippure_parser import (
    SOURCE_IPPURE,
    IppureDualResult,
    normalize_exact_ip,
)
from app.purity_diagnostics import PurityCooldown
from app.schedule import now_cst
from app.score_cache import ScoreCache

log = logging.getLogger(__name__)


@dataclass
class _InflightSlot:
    event: threading.Event = field(default_factory=threading.Event)
    result: dict | None = None


class ExitProbeCoordinator:
    def __init__(
        self,
        score_cache: ScoreCache | None,
        attr_store: ExitAttributeStore | None,
        *,
        ttl_hours: int = 24,
        lease_timeout_s: float = 35.0,
        cooldown: PurityCooldown | None = None,
    ):
        self.score_cache = score_cache
        self.attr_store = attr_store
        self.ttl_hours = max(1, min(int(ttl_hours or 24), 720))
        self.lease_timeout_s = max(0.5, float(lease_timeout_s))
        self.cooldown = cooldown or PurityCooldown()

        self._lock = threading.Lock()
        self._inflight: dict[tuple[str, str, str], _InflightSlot] = {}
        self._unique_ips: set[tuple[str, str]] = set()
        self._requests_total = 0
        self._cache_hits = 0
        self._coalesced_count = 0
        self._rate_limited_count = 0

    def metrics(self) -> dict[str, int]:
        with self._lock:
            return {
                "unique_exit_ips": len(self._unique_ips),
                "ippure_requests_total": self._requests_total,
                "cache_hits": self._cache_hits,
                "coalesced_count": self._coalesced_count,
                "rate_limited_count": self._rate_limited_count,
            }

    def _read_cached_score(self, ip: str) -> tuple[int | None, str | None, str | None]:
        if self.score_cache is None:
            return None, None, None
        row = self.score_cache._read(ip, "score")
        if not row:
            return None, None, None
        return row[0], row[1], row[2]

    def _read_cached_attr(self, ip: str, family: str) -> dict | None:
        if self.attr_store is None:
            return None
        return self.attr_store.get(ip, family, SOURCE_IPPURE)

    def _build_from_cache(self, ip: str, family: str, cached_score, cached_attr, *,
                          score_source: str | None, attr_override_status: str | None = None,
                          error_reason: str | None = None) -> dict:
        out: dict = {
            "exit_ip": ip,
            "ip_family": family,
            "measured": False,
        }
        if cached_score and cached_score[0] is not None:
            out["score"] = int(cached_score[0])
            out["score_source"] = score_source or "history"
            if cached_score[1]:
                out["country"] = cached_score[1]
        else:
            out["score"] = None
            out["score_source"] = "none"

        if cached_attr:
            out["attr_status"] = attr_override_status or cached_attr.get("status")
            out["is_residential"] = cached_attr.get("is_residential")
            out["is_broadcast"] = cached_attr.get("is_broadcast")
            out["asn"] = cached_attr.get("asn")
            out["as_organization"] = cached_attr.get("as_organization")
            out["attr_checked_at"] = cached_attr.get("checked_at")
            out["attr_expires_at"] = cached_attr.get("expires_at")
            out["attr_error_reason"] = error_reason or cached_attr.get("error_reason")
            if cached_attr.get("country_code") and not out.get("country"):
                out["country"] = cached_attr["country_code"]
        else:
            out["attr_status"] = attr_override_status or "failed"
            out["is_residential"] = None
            out["is_broadcast"] = None
            out["asn"] = None
            out["as_organization"] = None
            out["attr_checked_at"] = None
            out["attr_expires_at"] = None
            out["attr_error_reason"] = error_reason
        return out

    def probe_dual(
        self,
        exit_ip: str | None,
        fetch_fn: Callable[[], dict],
        *,
        enabled: bool = True,
        verified_ipv6: bool = False,
    ) -> dict:
        if not enabled:
            norm_ip, norm_fam = normalize_exact_ip(exit_ip)
            return {
                "measured": False,
                "score": None,
                "score_source": "none",
                "attr_status": "disabled",
                "is_residential": None,
                "is_broadcast": None,
                "asn": None,
                "as_organization": None,
                "exit_ip": norm_ip,
                "ip_family": norm_fam,
            }

        norm_ip, norm_fam = normalize_exact_ip(exit_ip)
        if not norm_ip or not norm_fam:
            # No verified IP yet: execute directly without single-flight key sharing
            raw = fetch_fn()
            self._add_requests(raw)
            return self._persist_live_result(raw, fallback_ip=None, fallback_family=None)

        flight_key = (norm_ip, norm_fam, SOURCE_IPPURE)
        with self._lock:
            self._unique_ips.add((norm_ip, norm_fam))

        today = now_cst().date().isoformat()
        cached_score = self._read_cached_score(norm_ip)
        cached_attr = self._read_cached_attr(norm_ip, norm_fam)
        score_fresh = bool(cached_score[0] is not None and isinstance(cached_score[2], str) and cached_score[2][:10] == today)
        attr_fresh = bool(self.attr_store and self.attr_store.is_fresh(cached_attr))
        if score_fresh and attr_fresh:
            with self._lock:
                self._cache_hits += 1
            return self._build_from_cache(norm_ip, norm_fam, cached_score, cached_attr, score_source="daily")

        # Single-Flight election
        leader = False
        with self._lock:
            slot = self._inflight.get(flight_key)
            if slot is None:
                slot = _InflightSlot()
                self._inflight[flight_key] = slot
                leader = True
            else:
                self._coalesced_count += 1

        if not leader:
            completed = slot.event.wait(timeout=self.lease_timeout_s)
            if completed and isinstance(slot.result, dict):
                if slot.result.get("_retry_individually"):
                    # Leader encountered a per-tunnel ip_mismatch; probe independently on follower tunnel.
                    raw = fetch_fn()
                    self._add_requests(raw)
                    return self._persist_live_result(
                        raw, fallback_ip=norm_ip, fallback_family=norm_fam,
                        cached_score=cached_score, cached_attr=cached_attr,
                    )
                shared = dict(slot.result)
                shared["measured"] = False
                if shared.get("score") is not None and shared.get("score_source") == "current":
                    shared["score_source"] = "daily"
                return shared
            # Lease expired: fall back to cache rather than deadlocking
            return self._build_from_cache(
                norm_ip, norm_fam, cached_score, cached_attr,
                score_source="history" if cached_score[0] is not None else "none",
                attr_override_status=cached_attr["status"] if cached_attr else "failed",
                error_reason="单飞等待超时",
            )

        try:
            # Re-check cache after winning election (another leader may just have finished)
            cached_score = self._read_cached_score(norm_ip)
            cached_attr = self._read_cached_attr(norm_ip, norm_fam)
            score_fresh = bool(cached_score[0] is not None and isinstance(cached_score[2], str) and cached_score[2][:10] == today)
            attr_fresh = bool(self.attr_store and self.attr_store.is_fresh(cached_attr))
            if score_fresh and attr_fresh:
                with self._lock:
                    self._cache_hits += 1
                res = self._build_from_cache(norm_ip, norm_fam, cached_score, cached_attr, score_source="daily")
                slot.result = res
                return res

            # Respect cooldown for rate-limited / challenged endpoints
            rem = self.cooldown.remaining(norm_ip)
            if rem:
                res = self._build_from_cache(
                    norm_ip, norm_fam, cached_score, cached_attr,
                    score_source="history" if cached_score[0] is not None else "none",
                    attr_override_status=cached_attr["status"] if cached_attr else "failed",
                    error_reason=rem.get("reason") or "冷却退避中",
                )
                res["score_cooldown"] = rem
                slot.result = res
                return res

            raw = fetch_fn()
            self._add_requests(raw)
            res = self._persist_live_result(raw, fallback_ip=norm_ip, fallback_family=norm_fam,
                                            cached_score=cached_score, cached_attr=cached_attr)
            # Never broadcast leader's per-tunnel ip_mismatch to healthy coalesced followers.
            if res.get("purity_ip_mismatch"):
                slot.result = {"_retry_individually": True}
            else:
                slot.result = res
            return res
        finally:
            with self._lock:
                if self._inflight.get(flight_key) is slot:
                    del self._inflight[flight_key]
            slot.event.set()

    def _add_requests(self, raw: dict | None) -> None:
        attempts = 1
        if isinstance(raw, dict):
            raw_att = raw.get("attempts")
            if isinstance(raw_att, int) and not isinstance(raw_att, bool) and raw_att > 0:
                attempts = raw_att
        with self._lock:
            self._requests_total += attempts

    def _persist_live_result(
        self,
        raw: dict,
        *,
        fallback_ip: str | None,
        fallback_family: str | None,
        cached_score=(None, None, None),
        cached_attr: dict | None = None,
    ) -> dict:
        if raw.get("rate_limited"):
            with self._lock:
                self._rate_limited_count += 1

        dual: IppureDualResult | None = raw.get("_dual_result")
        if dual is None:
            # Handle plain legacy mock return dicts gracefully
            if raw.get("measured") and type(raw.get("score")) is int:
                obs_ip, obs_fam = normalize_exact_ip(raw.get("exit_ip") or fallback_ip)
                if obs_ip and self.score_cache is not None:
                    self.score_cache._write(obs_ip, "score", raw)
                out = dict(raw)
                out["score_source"] = "current"
                if obs_ip:
                    out["exit_ip"] = obs_ip
                    out["ip_family"] = obs_fam
                return out
            if fallback_ip and fallback_family:
                fb = self._build_from_cache(
                    fallback_ip, fallback_family, cached_score, cached_attr,
                    score_source="history" if cached_score[0] is not None else "none",
                    attr_override_status=cached_attr["status"] if cached_attr else "failed",
                    error_reason=raw.get("score_error"),
                )
                for k in ("score_error", "score_failures", "score_cooldown", "rate_limited", "attempts"):
                    if k in raw:
                        fb[k] = raw[k]
                return fb
            return {**raw, "score_source": "none"}

        if dual.status == "ip_mismatch":
            res = self._build_from_cache(
                fallback_ip or dual.observed_ip or "",
                fallback_family or dual.ip_family or "ipv4",
                None, None, score_source="none",
                attr_override_status="ip_mismatch",
                error_reason=dual.error_reason,
            )
            res["purity_ip_mismatch"] = True
            if dual.observed_ip:
                from app.fixed_exit import public_ip as _public_ip
                clean_mismatch = _public_ip(dual.observed_ip)
                if clean_mismatch:
                    res["purity_mismatch_ip"] = clean_mismatch
            res["score_error"] = dual.error_reason
            return res

        if dual.status != "ok" or not dual.observed_ip or not dual.ip_family:
            if fallback_ip and fallback_family:
                fb = self._build_from_cache(
                    fallback_ip, fallback_family, cached_score, cached_attr,
                    score_source="history" if cached_score[0] is not None else "none",
                    attr_override_status=cached_attr["status"] if cached_attr else "failed",
                    error_reason=raw.get("score_error") or dual.error_reason,
                )
                for k in ("score_error", "score_failures", "score_cooldown", "rate_limited", "attempts"):
                    if k in raw:
                        fb[k] = raw[k]
                return fb
            return {
                "measured": False,
                "score": None,
                "score_source": "none",
                "attr_status": "failed",
                "is_residential": None,
                "is_broadcast": None,
                "asn": None,
                "as_organization": None,
                "attr_error_reason": raw.get("score_error") or dual.error_reason,
                "score_error": raw.get("score_error") or dual.error_reason,
                "rate_limited": bool(raw.get("rate_limited")),
                "score_cooldown": raw.get("score_cooldown"),
            }

        # Valid IP match: persist Track A and Track B INDEPENDENTLY
        obs_ip = dual.observed_ip
        obs_fam = dual.ip_family
        attrs = dual.attributes
        purity = dual.purity
        checked_at = None
        expires_at = None
        if self.attr_store is not None and attrs.status in ("valid", "partial"):
            if self.attr_store.upsert(attrs, ttl_hours=self.ttl_hours):
                saved = self.attr_store.get(obs_ip, obs_fam, SOURCE_IPPURE)
                if saved:
                    checked_at = saved.get("checked_at")
                    expires_at = saved.get("expires_at")

        country = attrs.country_code or raw.get("country")
        out: dict = {
            "exit_ip": obs_ip,
            "ip_family": obs_fam,
            "country": country,
            "attr_status": attrs.status,
            "is_residential": attrs.is_residential,
            "is_broadcast": attrs.is_broadcast,
            "asn": attrs.asn,
            "as_organization": attrs.as_organization,
            "attr_checked_at": checked_at,
            "attr_expires_at": expires_at,
            "attr_error_reason": attrs.error_reason,
            "expected_ip": raw.get("expected_ip"),
            "match": raw.get("match"),
            "ippure_url": raw.get("ippure_url"),
            "attempts": raw.get("attempts", 1),
            "score_failures": raw.get("score_failures", []),
            "rate_limited": bool(raw.get("rate_limited")),
        }
        if purity.score_valid and purity.score is not None:
            if self.score_cache is not None:
                self.score_cache._write(obs_ip, "score", {"score": purity.score, "country": country})
            out["measured"] = True
            out["score"] = purity.score
            out["score_source"] = "current"
        else:
            out["measured"] = False
            out["score"] = cached_score[0] if cached_score[0] is not None else None
            out["score_source"] = "history" if cached_score[0] is not None else "none"
            out["score_error"] = raw.get("score_error") or "评分接口没有返回有效分数"
            if raw.get("purity_observed_ip"):
                out["purity_observed_ip"] = raw["purity_observed_ip"]
        return out
