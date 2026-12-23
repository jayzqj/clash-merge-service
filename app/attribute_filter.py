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


def _row_entry_route_group(row: dict) -> str | None:
    if row.get("entry_group_id"):
        return row["entry_group_id"]
    # Older entry_subnet runs already included the exact group in the key.
    gkey = row.get("exit_group_key")
    if isinstance(gkey, str) and gkey and not gkey.startswith("unverified|"):
        parts = gkey.split("|", 2)
        if len(parts) >= 3 and parts[2]:
            return parts[2]
    return None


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
        columns = {r[1] for r in conn.execute("PRAGMA table_info(publish_decisions)")}
        entry_column = "d.entry_group_id" if "entry_group_id" in columns else "NULL"
        rows = [
            dict(r) for r in conn.execute(
                f"""SELECT d.config_id, d.display_name, d.protocol, d.exit_ip, d.decision_role,
                          d.standby_rank, d.exit_group_key, d.reject_stage,
                          d.purity_score, d.is_residential, d.is_broadcast,
                          d.assigned_groups,
                          COALESCE(p.connectivity_skipped, 0) AS connectivity_skipped,
                          {entry_column} AS entry_group_id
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
    dedup_enabled = bool(draft_overrides.get("exit_dedup_enabled", cfg.data.get("exit_dedup_enabled", True)))
    raw_dedup_mode = draft_overrides.get("exit_dedup_mode", cfg.data.get("exit_dedup_mode", "exit_protocol"))
    dedup_mode = raw_dedup_mode if raw_dedup_mode in ("exit_protocol", "entry_subnet") else "exit_protocol"
    raw_max_per_exit = draft_overrides.get("exit_dedup_max_per_exit", cfg.data.get("exit_dedup_max_per_exit", 1))
    max_per_exit = (
        max(1, raw_max_per_exit)
        if isinstance(raw_max_per_exit, int) and not isinstance(raw_max_per_exit, bool)
        else 1
    )
    eligible.sort(key=lambda r: (
        r["standby_rank"] if r.get("standby_rank") is not None else 999,
        r["config_id"],
    ))
    missing_entry = False

    def entry_key(row: dict) -> str:
        nonlocal missing_entry
        group = _row_entry_route_group(row)
        if group:
            return group
        missing_entry = True
        return f"cid:{row['config_id']}"

    if not dedup_enabled:
        projected_winners = eligible
    else:
        grouped: dict[str, list[dict]] = {}
        row_keys: list[tuple[dict, str | None]] = []
        for r in eligible:
            exit_ip = r.get("exit_ip")
            if exit_ip:
                proto = (r.get("protocol") or "").lower()
                if dedup_mode == "entry_subnet":
                    gkey = f"{proto}|{exit_ip}|{entry_key(r)}"
                else:
                    gkey = f"{proto}|{exit_ip}"
            else:
                gkey = r.get("exit_group_key")
            row_keys.append((r, gkey))
            if gkey:
                grouped.setdefault(gkey, []).append(r)

        selected_ids: set[str] = set()
        for gkey, members in grouped.items():
            if max_per_exit == 1 or len(members) <= 1:
                selected_ids.add(members[0]["config_id"])
                continue
            chosen: list[dict] = []
            chosen_ids: set[str] = set()
            if dedup_mode == "exit_protocol":
                seen_entries: set[str] = set()
                for m in members:
                    egroup = entry_key(m)
                    if egroup in seen_entries:
                        continue
                    seen_entries.add(egroup)
                    chosen.append(m)
                    chosen_ids.add(m["config_id"])
                    if len(chosen) == max_per_exit:
                        break
            if len(chosen) < max_per_exit:
                for m in members:
                    if m["config_id"] in chosen_ids:
                        continue
                    chosen.append(m)
                    chosen_ids.add(m["config_id"])
                    if len(chosen) == max_per_exit:
                        break
            selected_ids.update(chosen_ids)

        projected_winners = [r for r, gkey in row_keys if not gkey or r["config_id"] in selected_ids]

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
    if missing_entry:
        warning = "历史记录缺少入口分组标识，已将未知入口视为独立分组，预览结果可能与实际去重不同。"
        guard_warning = (guard_warning or "") + warning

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
