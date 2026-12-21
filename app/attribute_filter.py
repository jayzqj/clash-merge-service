"""Independent exit attribute qualification filter, optional attribute group,
and policy dry-run preview against the latest telemetry run.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from app.decision_store import _connect
from app.groups import TEST_INTERVAL, TEST_TOLERANCE, TEST_URL
from app.merge import dedup_key

ATTRIBUTE_GROUP_NAME = "🏠 住宅非广播优选"
ATTRIBUTE_PARENTS = ("🚀 手动选择", "🤖 国外AI")


def filter_by_attributes(cfg, proxies: list[dict], records: dict) -> tuple[list[dict], dict]:
    """Filter nodes by independent IPPure exit attributes.

    Active ONLY when ``purity_attr_mode == 'dual_track'`` AND
    ``attribute_filter_enabled`` is True. ``shadow`` and ``exit_only``
    modes never drop nodes here.
    """
    mode = getattr(cfg, "purity_attr_mode", cfg.data.get("purity_attr_mode", "shadow"))
    enabled = bool(cfg.data.get("attribute_filter_enabled", False))
    purity_on = bool(cfg.data.get("purity_enabled", True))
    require_res = bool(cfg.data.get("attribute_require_residential", False))
    forbid_bc = bool(cfg.data.get("attribute_forbid_broadcast", False))
    active = mode == "dual_track" and enabled and purity_on and (require_res or forbid_bc)
    if not active:
        return proxies, {
            "attribute_filter_enabled": enabled,
            "attribute_filter_active": False,
            "attribute_filter_input": len(proxies),
            "attribute_filter_kept": len(proxies),
            "attribute_filter_excluded": 0,
        }

    kept = []
    for p in proxies:
        rec = records.get(dedup_key(p), {})
        if rec.get("connectivity_skipped"):
            kept.append(p)
            continue
        if require_res and rec.get("is_residential") is not True:
            continue
        if forbid_bc and rec.get("is_broadcast") is not False:
            continue
        kept.append(p)

    return kept, {
        "attribute_filter_enabled": enabled,
        "attribute_filter_active": True,
        "attribute_filter_input": len(proxies),
        "attribute_filter_kept": len(kept),
        "attribute_filter_excluded": len(proxies) - len(kept),
    }


def add_attribute_group(doc: dict, proxies: list[dict],
                        records_by_name: dict[str, dict], cfg) -> dict:
    """Optionally add ``🏠 住宅非广播优选`` url-test group in dual_track mode."""
    mode = getattr(cfg, "purity_attr_mode", cfg.data.get("purity_attr_mode", "shadow"))
    enabled = bool(cfg.data.get("attribute_group_enabled", False))
    if mode != "dual_track" or not enabled:
        return {}

    members = []
    for p in proxies:
        if str(p.get("type", "")).lower() == "http":
            continue
        name = str(p.get("name", ""))
        rec = records_by_name.get(name) or {}
        if rec.get("is_residential") is True and rec.get("is_broadcast") is False:
            members.append(name)

    group = {
        "name": ATTRIBUTE_GROUP_NAME,
        "type": "url-test",
        "proxies": members if members else ["REJECT"],
        "url": TEST_URL,
        "interval": TEST_INTERVAL,
        "tolerance": TEST_TOLERANCE,
    }
    groups = doc.setdefault("proxy-groups", [])
    names = [str(g.get("name", "")) for g in groups]
    if ATTRIBUTE_GROUP_NAME in names:
        groups.pop(names.index(ATTRIBUTE_GROUP_NAME))
        names = [str(g.get("name", "")) for g in groups]

    if "🎯 纯净优选" in names:
        groups.insert(names.index("🎯 纯净优选") + 1, group)
    elif "🤖 国外AI" in names:
        groups.insert(names.index("🤖 国外AI") + 1, group)
    elif "🚀 手动选择" in names:
        groups.insert(names.index("🚀 手动选择") + 1, group)
    else:
        groups.append(group)

    parents_added = []
    for g in groups:
        if str(g.get("name", "")) in ATTRIBUTE_PARENTS:
            plist = g.setdefault("proxies", [])
            if ATTRIBUTE_GROUP_NAME not in plist:
                plist.append(ATTRIBUTE_GROUP_NAME)
                parents_added.append(str(g["name"]))

    return {
        "attribute_group": ATTRIBUTE_GROUP_NAME,
        "attribute_group_members": len(members),
        "attribute_group_parents": parents_added,
    }


def _passes_policy(row: dict, *, mode: str, purity_on: bool, purity_filter: bool,
                   purity_threshold: float, attr_filter: bool, req_res: bool, forbid_bc: bool) -> bool:
    if row.get("connectivity_skipped"):
        return True
    if purity_filter and mode != "exit_only":
        score = row.get("purity_score")
        if score is None or score > purity_threshold:
            return False
    if mode == "dual_track" and purity_on and attr_filter:
        if req_res and row.get("is_residential") != 1:
            return False
        if forbid_bc and row.get("is_broadcast") != 0:
            return False
    return True


def _parse_groups(raw: Any) -> list[str]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw) if isinstance(raw, str) else raw
        return [str(x) for x in parsed] if isinstance(parsed, list) else []
    except ValueError:
        return []


def preview_policy_diff(db_path: Path, cfg, draft_overrides: dict[str, Any]) -> dict:
    """Dry-run policy diff against the latest successful full/exit_only telemetry run."""
    empty = {
        "has_baseline": False,
        "run_id": None,
        "current_published_count": 0,
        "projected_published_count": 0,
        "added_nodes": [],
        "removed_nodes": [],
        "groups": [],
        "guard_warning": None,
    }
    if not db_path.exists():
        return empty
    try:
        conn = _connect(db_path)
    except sqlite3.Error:
        return empty
    try:
        baseline = conn.execute(
            "SELECT run_id FROM runs WHERE ok = 1 AND kind IN ('full', 'exit_only') "
            "ORDER BY started_at DESC, run_id DESC LIMIT 1"
        ).fetchone()
        if not baseline:
            return empty
        resolved = baseline["run_id"]
        rows = [
            dict(r) for r in conn.execute(
                """SELECT d.config_id, d.display_name, d.protocol, d.exit_ip, d.decision_role,
                          d.standby_rank, d.exit_group_key, d.reject_stage,
                          d.purity_score, d.is_residential, d.is_broadcast,
                          d.assigned_groups,
                          COALESCE(p.connectivity_skipped, 0) AS connectivity_skipped
                   FROM publish_decisions d
                   LEFT JOIN chain_probes p ON p.probe_id = d.probe_id
                   WHERE d.run_id = ?""",
                (resolved,),
            ).fetchall()
        ]
    finally:
        conn.close()

    if not rows:
        return {**empty, "has_baseline": False, "run_id": resolved}

    current_winners = [r for r in rows if r["decision_role"] == "winner"]
    current_ids = {r["config_id"] for r in current_winners}

    # Include standby peers so tightening a winner promotes a qualifying standby in the same group.
    toggle_pool = [
        r for r in rows
        if r["decision_role"] in ("winner", "standby")
        or r.get("reject_stage") in ("purity_filter", "attribute_filter")
    ]

    mode = draft_overrides.get("purity_attr_mode", cfg.data.get("purity_attr_mode", "shadow"))
    purity_on = bool(draft_overrides.get("purity_enabled", cfg.data.get("purity_enabled", True)))
    purity_filter = bool(draft_overrides.get("purity_filter_enabled", cfg.data.get("purity_filter_enabled", False)))
    purity_threshold = float(draft_overrides.get("purity_threshold", cfg.data.get("purity_threshold", 15)))
    attr_filter = bool(draft_overrides.get("attribute_filter_enabled", cfg.data.get("attribute_filter_enabled", False)))
    req_res = bool(draft_overrides.get("attribute_require_residential", cfg.data.get("attribute_require_residential", False)))
    forbid_bc = bool(draft_overrides.get("attribute_forbid_broadcast", cfg.data.get("attribute_forbid_broadcast", False)))
    attr_group = bool(draft_overrides.get("attribute_group_enabled", cfg.data.get("attribute_group_enabled", False)))

    eligible = [
        r for r in toggle_pool
        if _passes_policy(
            r, mode=mode, purity_on=purity_on, purity_filter=purity_filter,
            purity_threshold=purity_threshold, attr_filter=attr_filter,
            req_res=req_res, forbid_bc=forbid_bc,
        )
    ]

    # Simulate per-exit-group deduplication & standby promotion (stable order: standby_rank, config_id).
    dedup_enabled = bool(cfg.data.get("exit_dedup_enabled", True))
    eligible.sort(key=lambda r: (
        r["standby_rank"] if r.get("standby_rank") is not None else 999,
        r["config_id"],
    ))
    seen_groups: set[str] = set()
    projected_winners = []
    for r in eligible:
        if dedup_enabled:
            gkey = r.get("exit_group_key")
            if not gkey and r.get("exit_ip"):
                gkey = f"{(r.get('protocol') or '').lower()}|{r['exit_ip']}"
            if gkey:
                if gkey in seen_groups:
                    continue
                seen_groups.add(gkey)
        projected_winners.append(r)

    projected_ids = {r["config_id"] for r in projected_winners}
    added = [r["display_name"] for r in projected_winners if r["config_id"] not in current_ids]
    removed = [r["display_name"] for r in current_winners if r["config_id"] not in projected_ids]

    # Group baselines come strictly from actual assigned_groups on current winners.
    cur_lp_count = sum("🎯 纯净优选" in _parse_groups(r.get("assigned_groups")) for r in current_winners)
    proj_lp_count = sum(
        (r.get("protocol") or "").lower() != "http"
        and r.get("purity_score") is not None and r["purity_score"] <= 15
        for r in projected_winners
    ) if mode != "exit_only" else 0
    groups = [{
        "name": "🎯 纯净优选",
        "current_count": cur_lp_count,
        "projected_count": proj_lp_count,
        "emptied": cur_lp_count > 0 and proj_lp_count == 0,
    }]

    cur_attr_count = sum(ATTRIBUTE_GROUP_NAME in _parse_groups(r.get("assigned_groups")) for r in current_winners)
    if (mode == "dual_track" and attr_group) or cur_attr_count > 0:
        proj_attr_count = sum(
            (r.get("protocol") or "").lower() != "http"
            and r.get("is_residential") == 1 and r.get("is_broadcast") == 0
            for r in projected_winners
        ) if (mode == "dual_track" and attr_group) else 0
        groups.append({
            "name": ATTRIBUTE_GROUP_NAME,
            "current_count": cur_attr_count,
            "projected_count": proj_attr_count,
            "emptied": cur_attr_count > 0 and proj_attr_count == 0,
        })

    guard_warning = None
    if len(current_winners) > 0 and len(projected_winners) == 0:
        guard_warning = "新策略将使可发布节点归零，请确认筛选条件是否过严。"
    elif any(g["emptied"] for g in groups):
        emptied_names = "、".join(g["name"] for g in groups if g["emptied"])
        guard_warning = f"新策略将使分组 {emptied_names} 变为 REJECT（空成员）。"

    return {
        "has_baseline": True,
        "run_id": resolved,
        "current_published_count": len(current_winners),
        "projected_published_count": len(projected_winners),
        "added_nodes": added[:100],
        "removed_nodes": removed[:100],
        "groups": groups,
        "guard_warning": guard_warning,
    }
