"""Node evidence, single-node connectivity checks and policy previews."""
from __future__ import annotations

import json
import logging
import sqlite3
import threading
from pathlib import Path
from typing import Callable, Literal

import yaml
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

from app.attribute_filter import preview_policy_diff
from app.attribute_store import (
    clear_exit_cache,
    clear_preview,
    list_merged_exit_attributes,
)
from app.decision_store import (
    get_node_detail,
    get_run_funnel,
    list_runs,
    query_nodes,
    telemetry_path,
)
from app.dialer import is_backend, is_udp
from app.merge import config_id as proxy_id
from app.pipeline import GUARD_MIN_PREVIOUS, GUARD_MIN_RATIO, _published_proxy_count
from app.purity import retest_node
from app.review import restriction
from app.score_cache import list_ip_scores, normalized_ip, score_fresh
from app.v2rayn import UnsupportedNode, share_link

log = logging.getLogger(__name__)


def _attach_cached_scores(directory: Path, entries: list[tuple[str | None, dict]]) -> None:
    """Show the current exact-IP cache alongside missing batch scores."""
    targets = [(ip, row) for value, row in entries if (ip := normalized_ip(value))]
    if not targets:
        return
    try:
        scores = list_ip_scores(directory, ips={ip for ip, _ in targets})
    except (OSError, sqlite3.Error) as exc:
        log.warning("Node score cache unavailable: %s", type(exc).__name__)
        return
    cached = {
        item["ip"]: {"score": item["score"], "checked_at": item["updated"], "fresh": score_fresh(item["updated"])}
        for item in scores if "score" in item
    }
    for ip, row in targets:
        if ip in cached:
            row["cached_score"] = cached[ip]


def _snapshot_proxies(cfg, published):
    if published:
        doc = yaml.load(Path(cfg.output_path).read_bytes(), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
        return doc["proxies"]
    snapshot = cfg.path.parent / "node-review" / "latest.json"
    rows = json.loads(snapshot.read_bytes())["rows"]
    return (row["proxy"] for row in rows)


def _protocol_fields(cfg, node):
    # Name and dialer-proxy are outside the digest. Keep the snapshot's
    # chain reference and use the selected decision's display name.
    for proxy in _snapshot_proxies(cfg, node["decision_role"] == "winner"):
        if proxy_id(proxy) == node["config_id"]:
            return dict(proxy, name=node["display_name"] or proxy.get("name"))
    return None


def _retest_chain(cfg, detail):
    node = detail["node"]
    probe = detail.get("probe") or {}
    chain = probe.get("front_chain") or []
    if len(chain) > 1:
        raise HTTPException(409, "该批次记录了多级前置，无法还原测速链路")
    front_ids = {cid for cid in [*chain, node.get("front_config_id"), probe.get("front_config_id")] if cid}
    if len(front_ids) > 1 or node["config_id"] in front_ids or (chain and not chain[0]):
        raise HTTPException(409, "该批次的前置链路记录冲突，无法重测")
    front_id = next(iter(front_ids), None)
    wanted = {node["config_id"]}
    if front_id:
        wanted.add(front_id)
    found = {}
    # A node can move between the published and rejected sets after this run.
    published = node["decision_role"] == "winner"
    for use_output in (published, not published):
        try:
            for proxy in _snapshot_proxies(cfg, use_output):
                cid = proxy_id(proxy)
                if cid in wanted:
                    found[cid] = proxy
                    if found.keys() == wanted:
                        break
        except FileNotFoundError:
            continue
        if found.keys() == wanted:
            break
    if front_id and front_id not in found and cfg.check_front and proxy_id(cfg.check_front) == front_id:
        found[front_id] = cfg.check_front
    if node["config_id"] not in found:
        raise HTTPException(404, "当前快照中找不到该批次的节点配置")
    proxy = dict(found[node["config_id"]], name=node["display_name"])
    front = found.get(front_id)
    for item in found.values():
        if reason := restriction(item):
            raise HTTPException(422, f"{reason}，无法重测")
    # A recorded chain survives changes to source settings and display names.
    if front_id:
        if not front or is_udp(proxy) or is_backend(front, keywords=()):
            raise HTTPException(409, "无法还原该节点的前置链路，请重新执行整轮检测")
        return proxy, front
    sources = detail.get("sources") or []
    # Use the selected run's role. Only legacy references need today's source settings.
    legacy = [source for source in sources if source.get("requires_front") is None]
    source_ids = {source.get("source_id") for source in legacy if source.get("source_id")}
    by_source = any(s.get("id") in source_ids and s.get("backend") is True for s in cfg.subscriptions)
    aliases = [s["alias_name"] for s in legacy if s.get("alias_name")]
    by_name = (not sources or bool(legacy)) and any(
        is_backend(dict(proxy, name=name), cfg.backend_keywords) for name in aliases or [proxy["name"]])
    requires_front = any(s.get("requires_front") is True for s in sources)
    if not is_udp(proxy) and (requires_front or by_source or by_name or is_backend(proxy, keywords=())):
        raise HTTPException(409, "无法还原该节点的前置链路，请重新执行整轮检测")
    return proxy, None


class ExitAttributeClearIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope: Literal["ip", "expired", "all"]
    ip: str | None = Field(default=None, max_length=64)


class PolicyPreviewIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    exit_dedup_enabled: bool | None = Field(default=None, strict=True)
    exit_dedup_mode: Literal["exit_protocol", "entry_subnet"] | None = None
    exit_dedup_max_per_exit: int | None = Field(default=None, strict=True, ge=1, le=10)
    purity_keep_unscored_on_rate_limit: bool | None = Field(default=None, strict=True)
    purity_enabled: bool | None = None
    purity_attr_mode: Literal["shadow", "dual_track", "exit_only"] | None = None
    purity_filter_enabled: bool | None = None
    purity_threshold: float | None = Field(default=None, ge=0, le=100)
    attribute_filter_enabled: bool | None = None
    attribute_require_residential: bool | None = None
    attribute_forbid_broadcast: bool | None = None
    attribute_group_enabled: bool | None = None


def create_nodes_router(
    get_cfg: Callable,
    get_state: Callable,
    check_auth: Callable,
) -> APIRouter:
    router = APIRouter()
    retest_slots = threading.BoundedSemaphore(3)

    def _db_path() -> Path:
        return telemetry_path(get_cfg().path)

    @router.get("/api/runs")
    def api_runs(
        limit: int = Query(20, ge=1, le=100),
        kind: str = Query("", max_length=32),
        _user: str = Depends(check_auth),
    ):
        try:
            return list_runs(_db_path(), limit=limit, kind=kind.strip())
        except (OSError, sqlite3.Error) as exc:
            log.warning("api_runs failed: %s", type(exc).__name__)
            raise HTTPException(status_code=503, detail="读取运行历史失败，请检查决策库状态") from None

    @router.get("/api/runs/{run_id}/funnel")
    def api_run_funnel(
        run_id: str,
        _user: str = Depends(check_auth),
    ):
        try:
            result = get_run_funnel(_db_path(), run_id=run_id)
        except (OSError, sqlite3.Error) as exc:
            log.warning("api_run_funnel failed: %s", type(exc).__name__)
            raise HTTPException(status_code=503, detail="读取漏斗统计失败，请检查决策库状态") from None
        if result is None:
            raise HTTPException(status_code=404, detail="未找到指定运行批次")
        return result

    @router.get("/api/nodes")
    def api_nodes(
        run_id: str = Query("latest", max_length=64),
        role: Literal["all", "winner", "standby", "rejected", "ip_mismatch", "attr_incomplete"] = "all",
        reject_stage: str = Query("", max_length=64),
        attr_status: str = Query("", max_length=32),
        is_residential: Literal["all", "true", "false", "unknown"] = "all",
        is_broadcast: Literal["all", "true", "false", "unknown"] = "all",
        country: str = Query("", max_length=16),
        asn: int | None = Query(None, ge=1),
        score_min: int | None = Query(None, ge=0, le=100),
        score_max: int | None = Query(None, ge=0, le=100),
        unscored_only: bool = False,
        source_id: str = Query("", max_length=64),
        q: str = Query("", max_length=256),
        page: int = Query(1, ge=1),
        size: int = Query(50, ge=1, le=100),
        _user: str = Depends(check_auth),
    ):
        try:
            db_path = _db_path()
            result = query_nodes(
                db_path,
                run_id=run_id,
                role=role,
                reject_stage=reject_stage.strip(),
                attr_status=attr_status.strip(),
                is_residential=is_residential,
                is_broadcast=is_broadcast,
                country=country.strip(),
                asn=asn,
                score_min=score_min,
                score_max=score_max,
                unscored_only=unscored_only,
                source_id=source_id.strip(),
                q=q,
                page=page,
                size=size,
            )
            if result["mode"] != "exit_only":
                _attach_cached_scores(db_path.parent, [
                    (row["exit_ip"], row) for row in result["items"] if row["purity_score"] is None
                ])
            return result
        except (OSError, sqlite3.Error) as exc:
            log.warning("api_nodes failed: %s", type(exc).__name__)
            raise HTTPException(status_code=503, detail="读取节点列表失败，请检查决策库状态") from None

    @router.get("/api/nodes/{config_id}")
    def api_node_detail(
        config_id: str,
        run_id: str = Query("latest", max_length=64),
        _user: str = Depends(check_auth),
    ):
        cfg = get_cfg()
        threshold = cfg.data.get("purity_threshold", 15)
        try:
            result = get_node_detail(_db_path(), config_id, run_id=run_id, default_threshold=threshold)
        except (OSError, sqlite3.Error) as exc:
            log.warning("api_node_detail failed: %s", type(exc).__name__)
            raise HTTPException(status_code=503, detail="读取节点证据失败，请检查决策库状态") from None
        if result is None:
            raise HTTPException(status_code=404, detail="未找到指定节点决策记录")
        if result["mode"] != "exit_only" and result["purity"]["fraud_score"] is None:
            _attach_cached_scores(cfg.path.parent, [(result["exit"]["exit_ip"], result["purity"])])
        return result

    @router.post("/api/nodes/{config_id}/retest")
    def api_node_retest(
        config_id: str,
        run_id: str = Query(..., min_length=1, max_length=64),
        _user: str = Depends(check_auth),
    ):
        detail = api_node_detail(config_id, run_id, _user)
        if not retest_slots.acquire(blocking=False):
            raise HTTPException(429, "正在重测多个节点，请稍后再试")
        try:
            cfg = get_cfg()
            proxy, front = _retest_chain(cfg, detail)
            return retest_node(cfg, proxy, front)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, yaml.YAMLError):
            raise HTTPException(503, "无法完成重测，请检查节点配置和检测内核") from None
        finally:
            retest_slots.release()

    @router.post("/api/nodes/{config_id}/protocol")
    def api_node_protocol(
        config_id: str,
        run_id: str = Query(..., min_length=1, max_length=64),
        format: Literal["json", "link"] = "json",
        _user: str = Depends(check_auth),
    ):
        detail = api_node_detail(config_id, run_id, _user)
        try:
            fields = _protocol_fields(get_cfg(), detail["node"])
        except FileNotFoundError:
            fields = None
        except (OSError, ValueError, TypeError, KeyError, AttributeError, yaml.YAMLError):
            raise HTTPException(503, "读取协议配置失败，请稍后重试") from None
        if fields is None:
            raise HTTPException(404, "当前快照中已找不到与该批次完全匹配的节点配置")
        if format == "link":
            try:
                return {"link": share_link(fields)}
            except UnsupportedNode as exc:
                if str(exc) == "chain":
                    raise HTTPException(422, "此节点依赖前置代理，请复制 JSON 并保留对应的前置配置") from None
                raise HTTPException(422, "协议链接无法完整表达此配置，请复制 JSON") from None
            except (KeyError, ValueError, TypeError, AttributeError, OverflowError):
                raise HTTPException(422, "节点参数有误，无法生成协议链接，请复制 JSON 核对") from None
        return fields

    @router.post("/api/run/finish-preview")
    def api_run_finish_preview(_user: str = Depends(check_auth)):
        cfg = get_cfg()
        state = get_state()
        prev_count = _published_proxy_count(Path(cfg.output_path))
        running = bool(state.running and state.progress is not None)
        if running and state.progress is not None:
            snap = state.progress.snapshot()
            completed = int(snap.get("completed_nodes") or 0)
            total = int(snap.get("total_nodes") or 0)
            skipped = max(0, total - completed)
        else:
            completed = 0
            total = 0
            skipped = 0

        guard_risk = False
        warning = ""
        if running:
            if completed == 0:
                guard_risk = True
                warning = "尚无已完成检测的节点，提前结束将触发保护并保留原订阅。"
            elif prev_count is not None and prev_count >= GUARD_MIN_PREVIOUS and completed < prev_count * GUARD_MIN_RATIO:
                guard_risk = True
                warning = f"已完成节点（{completed}）显著低于当前发布（{prev_count}），可能触发保护阈值。"
            elif skipped > 0:
                warning = f"提前结束将跳过剩余 {skipped} 个未检测节点，仅基于已完成节点筛选发布。"
        else:
            warning = "当前没有正在执行的检测任务。"

        return {
            "running": running,
            "completed_nodes": completed,
            "total_nodes": total,
            "skipped_nodes": skipped,
            "previous_published_proxies": prev_count,
            "guard_risk": guard_risk,
            "warning": warning,
        }

    @router.get("/api/exit-attributes")
    def api_exit_attributes(
        q: str = Query("", max_length=256),
        country: str = Query("", max_length=16),
        asn: int | None = Query(None, ge=1),
        is_residential: Literal["all", "true", "false", "unknown"] = "all",
        is_broadcast: Literal["all", "true", "false", "unknown"] = "all",
        attr_status: str = Query("", max_length=32),
        comparison: Literal["lt", "gt"] = "lt",
        threshold: float | None = Query(None, ge=0, le=100),
        page: int = Query(1, ge=1),
        size: int = Query(20, ge=1, le=100),
        _user: str = Depends(check_auth),
    ):
        try:
            return list_merged_exit_attributes(
                get_cfg(),
                q=q,
                country=country.strip(),
                asn=asn,
                is_residential=is_residential,
                is_broadcast=is_broadcast,
                attr_status=attr_status.strip(),
                comparison=comparison,
                threshold=threshold,
                page=page,
                size=size,
            )
        except (OSError, sqlite3.Error) as exc:
            log.warning("api_exit_attributes failed: %s", type(exc).__name__)
            raise HTTPException(status_code=503, detail="读取出口属性缓存失败，请稍后重试") from None

    @router.post("/api/exit-attributes/clear-preview")
    def api_exit_attributes_clear_preview(
        payload: ExitAttributeClearIn,
        _user: str = Depends(check_auth),
    ):
        norm = normalized_ip(payload.ip) if payload.ip is not None else None
        if payload.scope == "ip" and not norm:
            raise HTTPException(status_code=400, detail="请输入有效的出口 IPv4 或 IPv6 地址")
        if payload.scope != "ip" and payload.ip is not None:
            raise HTTPException(status_code=400, detail="仅按单 IP 清理时可指定 IP")
        try:
            return clear_preview(get_cfg(), payload.scope, norm)
        except (OSError, sqlite3.Error) as exc:
            log.warning("api_exit_attributes_clear_preview failed: %s", type(exc).__name__)
            raise HTTPException(status_code=503, detail="统计缓存影响范围失败，请稍后重试") from None

    @router.post("/api/exit-attributes/clear")
    def api_exit_attributes_clear(
        payload: ExitAttributeClearIn,
        _user: str = Depends(check_auth),
    ):
        norm = normalized_ip(payload.ip) if payload.ip is not None else None
        if payload.scope == "ip" and not norm:
            raise HTTPException(status_code=400, detail="请输入有效的出口 IPv4 或 IPv6 地址")
        if payload.scope != "ip" and payload.ip is not None:
            raise HTTPException(status_code=400, detail="仅按单 IP 清理时可指定 IP")
        state = get_state()
        if state.running or not state.lock.acquire(blocking=False):
            raise HTTPException(status_code=409, detail="任务执行中，请在结束后清理缓存")
        try:
            return clear_exit_cache(get_cfg(), payload.scope, norm)
        except (OSError, ValueError, sqlite3.Error) as exc:
            log.warning("api_exit_attributes_clear failed: %s", type(exc).__name__)
            raise HTTPException(status_code=503, detail="清理出口属性缓存失败，请检查文件权限后重试") from None
        finally:
            state.lock.release()

    @router.post("/api/policy/preview")
    def api_policy_preview(
        payload: PolicyPreviewIn,
        _user: str = Depends(check_auth),
    ):
        overrides = {k: v for k, v in payload.model_dump().items() if v is not None}
        try:
            return preview_policy_diff(_db_path(), get_cfg(), overrides)
        except (OSError, sqlite3.Error) as exc:
            log.warning("api_policy_preview failed: %s", type(exc).__name__)
            raise HTTPException(status_code=503, detail="策略差异预览失败，请检查决策库状态") from None

    return router
