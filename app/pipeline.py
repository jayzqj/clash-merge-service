"""Pipeline + scheduler + run state.

Pipeline order (hard requirement):
1. fetch all enabled subscriptions (validated YAML, >0 nodes).
   A single failed source is SKIPPED (recorded in the report as
   ``sources_failed`` with its URL + reason) and the run continues
   with the rest; the run fails only if ALL sources fail. The ini
   fetch below is still fail-fast — the run cannot convert without it.
2. reject known country mismatches and internal servers, merge + dedup
3. pre-filter by the ini's exclude_remarks and excluded protocols
4. exclude known dynamic exits, optionally sample connectivity, verify exits and score
5. require a fixed exit and a permitted country, preferring the current exit
6. optional filter: current or last successful scores <= configured threshold;
   normalize display names (flag + Chinese country name; static
   nodes rebuilt as "🇺🇸 美国 静态31 1.2.3.4"), then sort by purity
   (measured asc, unmeasured last in original order) and prefix
   names with the measured score ("5% ...")
7. apply the ini locally using only verified nodes
8. record verified chains and bind TCP backends to the selectable front group
9. add the low-purity group (measured score <= 15, http excluded)
   to 手动选择 and 国外AI
10. guard: refuse unexpected empty/collapsed output, accounting for
    deliberate purity exclusions (an intentionally empty result is allowed)
11. atomically replace the output file — ONLY on full success.
    Any failure keeps the last good file and records step + reason.

``reapply_rules`` is a separate, lighter path for when the user
edits the ini on gist: it re-derives groups/rules from the CURRENT
published file with the fresh ini, without fetching subscriptions
or re-testing purity. It cannot restore nodes the pre-filter or
the availability rule removed — only a full round can.

Scheduler: internal asyncio loop, no cron. A threading lock makes
overlapping runs impossible: a scheduled/manual trigger while a run
is in progress is skipped and logged, never run concurrently (a
~270-node serial purity round can take tens of minutes, longer than
a short interval; ``purity_workers`` runs N mihomo instances in
parallel to cut that down).
"""
from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import logging
import os
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from app import converter as converter_mod
from app.attribute_filter import add_attribute_group, filter_by_attributes
from app.availability import load_availability, update_availability
from app.connectivity import (ensure_ipv6_entries, filter_connected,
                              retain_chain_dependencies, pin_tested_chains)
from app.config import Config
from app.converter import apply_exclude, parse_ini, validate_remote_ini as _validate_ini
from app.decision_store import DecisionRecorder
from app.dialer import (CURRENT_FRONT_KEYWORD, DEFAULT_BACKEND_KEYWORDS, fill_backend_groups, front_group_from_ini,
                        has_dialer, inject_dialer, is_backend, is_http, is_static, is_udp)
from app.fetcher import FetchError, fetch_subscription, fetch_text_cached, make_client
from app.groups import add_low_purity_group, tested_fronts, fill_current_front_groups
from app.merge import (config_id, dedup_key, filter_by_country, internal_server, merge_proxies, prefix_purity_names,
                       sort_by_purity, unique_name)
from app.mihomo_yaml import dump_mihomo
from app.names import (CC_TO_CN, FRONT_MARKER_RX, country_from_name, flag_for_cc,
                       has_exit_label, is_racknerd, normalize_name, published_exit_name,
                       racknerd_name, strip_score_prefix, valid_country_code)
from app.notify import failure_text, send_wechat, success_text
from app.purity import MihomoChecker
from app.fixed_exit import CN_SITES, CHANGED, DUPLICATE, DYNAMIC, UNKNOWN, ExitHistory, best_per_exit, public_ip, public_ipv4
from app.review import Review
from app.purity_diagnostics import PurityCooldown, score_issues
from app.purity_history import apply_history, filter_by_purity, published_scores
from app.schedule import in_execution_window, next_execution, normalize_next_run, now_cst
from app.score_cache import cache_counts
from app.processes import run_process, STOPPING
from app.runtime import subscription_url
from app.progress import RunCancelled, RunProgress
from app.output_names import append_ipv4_names, show_risk_score, subscription_document, subscription_names

log = logging.getLogger(__name__)
CST = timezone(timedelta(hours=8))

# Output guard: refuse to publish a file whose node count collapsed
# compared with the currently published one (e.g. an upstream returned
# a near-empty subscription, or the checker went haywire). The last
# good file is kept and the run is reported as failed at step "guard".
# Only a drop BELOW this share of the previous count trips it, so the
# normal "one of several sources failed" case still publishes.
GUARD_MIN_RATIO = 0.3
GUARD_MIN_PREVIOUS = 20

# Set by reschedule() so the scheduler re-reads next_run right away
# instead of sleeping out a delay computed from the old interval.
_wake: asyncio.Event | None = None


def _wake_event() -> asyncio.Event:
    global _wake
    if _wake is None:
        _wake = asyncio.Event()
    return _wake


_STAGE_MAP = {
    "地区初筛": "country_initial",
    "内网地址": "internal_server",
    "配置重复": "dedup",
    "关键词初筛": "prefilter",
    "协议过滤": "protocol_filter",
    "提前结束未检测": "early_finish",
    "历史动态出口预排除": "exit_history",
    "连通性失败": "connectivity",
    DYNAMIC: "fixed_exit",
    CHANGED: "fixed_exit",
    UNKNOWN: "fixed_exit",
    "地区复核": "country_review",
    "纯净度过滤": "purity_filter",
    "出口属性筛选": "attribute_filter",
    "改名后关键词": "renamed_filter",
    "前置失效": "chain_filter",
    DUPLICATE: "exit_dedup",
}


def _publish_version(out_path: Path) -> str | None:
    try:
        if out_path.exists():
            return hashlib.sha256(out_path.read_bytes()).hexdigest()[:16]
    except OSError:
        return None
    return None


def _assigned_groups_by_name(doc: dict) -> dict[str, list[str]]:
    mapping: dict[str, list[str]] = {}
    for group in doc.get("proxy-groups") or []:
        gname = str(group.get("name", ""))
        for member in group.get("proxies") or []:
            mapping.setdefault(str(member), []).append(gname)
    return mapping


def _now_cst() -> str:
    return datetime.now(CST).strftime("%Y-%m-%d %H:%M:%S")


async def _fetch_ini(cfg: Config, client, report: dict):
    text, cached = await fetch_text_cached(
        cfg.ini_url, client, cache_kind="ini", allow_cache_fallback=True, validator=_validate_ini)
    if cached:
        report["ini_cached_fallback"] = True
    return text, parse_ini(text)


class StepTimer:
    def __init__(self):
        self.current: str | None = None
        self.started: float | None = None
        self.values: dict[str, float] = {}

    def start(self, name: str) -> None:
        self.finish()
        self.current = name
        self.started = time.monotonic()

    def finish(self) -> None:
        if self.current is None or self.started is None:
            return
        self.values[self.current] = self.values.get(self.current, 0.0) + (
            time.monotonic() - self.started)
        self.current = None
        self.started = None

    def snapshot(self) -> dict[str, float]:
        return {name: round(seconds, 3) for name, seconds in self.values.items()}


@dataclass
class ServiceState:
    lock: threading.Lock = field(default_factory=threading.Lock)
    running: bool = False
    last_run: dict | None = None
    next_run: str | None = None
    last_error: str = ""
    runs_started: int = 0
    runs_skipped_overlap: int = 0
    progress: RunProgress | None = None
    purity_cooldown: PurityCooldown = field(default_factory=PurityCooldown)
    cf_cooldown: PurityCooldown = field(default_factory=PurityCooldown)
    ig_cooldown: PurityCooldown = field(default_factory=PurityCooldown)
    source_counts: dict = field(default_factory=dict)

    def record_count(self, source, count):
        self.source_counts[source['id']] = {
            'url_hash': hashlib.sha256(source['url'].encode()).hexdigest(),
            'count': count, 'time': now_cst().strftime('%Y-%m-%d %H:%M:%S')}

    def source_count(self, source, since=''):
        entry = self.source_counts.get(source.get('id'))
        if entry and entry['time'] >= since and entry['url_hash'] == hashlib.sha256(source['url'].encode()).hexdigest():
            return entry['count']
        return None

    def source_minimum(self, source: dict, global_minimum: int) -> int | None:
        if "min_nodes" in source:
            return source["min_nodes"]
        previous = self.source_count(source)
        if type(previous) is int and previous > 0:
            return min(global_minimum, (previous + 1) // 2)
        return None

    def status(self) -> dict:
        return {
            "running": self.running,
            "current_run": self.progress.snapshot() if self.running and self.progress else None,
            "last_run": self.last_run,
            "next_run": self.next_run,
            "last_error": self.last_error,
            "runs_started": self.runs_started,
            "runs_skipped_overlap": self.runs_skipped_overlap,
        }


def _state_file(cfg: Config) -> Path:
    return cfg.path.parent / "state.json"


def load_state(cfg: Config) -> ServiceState:
    state = ServiceState()
    try:
        raw = json.loads(_state_file(cfg).read_text(encoding="utf-8"))
        state.last_run = raw.get("last_run")
        state.next_run = raw.get("next_run")
        state.runs_started = raw.get("runs_started", 0)
        state.source_counts = raw.get('source_counts', {})
    except Exception:
        pass
    state.next_run = normalize_next_run(cfg, state.next_run)
    return state


def persist_state(cfg: Config, state: ServiceState) -> None:
    try:
        path = _state_file(cfg)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps({
            "last_run": state.last_run, "next_run": state.next_run,
            "runs_started": state.runs_started,
            "source_counts": {row['id']: state.source_counts[row['id']] for row in cfg.subscriptions
                              if row['id'] in state.source_counts},
        }, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, path)
    except Exception as e:  # noqa: BLE001 - state persistence is best-effort
        log.warning("state persist failed: %s", e)


def _published_proxy_count(out_path: Path) -> int | None:
    """Node count of the currently published file, or None if there
    is none / it cannot be parsed."""
    try:
        if not out_path.exists():
            return None
        doc = yaml.safe_load(out_path.read_text(encoding="utf-8")) or {}
        return len(doc.get("proxies") or [])
    except Exception:  # noqa: BLE001 - guard is advisory on a bad old file
        return None


def _guard_output(cfg: Config, doc: dict, report: dict) -> None:
    """Refuse unexpected empty/collapsed output, allowing deliberate exclusions. Raises
    FetchError("guard", ...); the last good file stays in place."""
    new = len(doc.get("proxies") or [])
    prev = _published_proxy_count(Path(cfg.output_path))
    report["guard_previous_proxies"] = prev
    # A hot check covers only the previous shortlist. Exclusions cannot offset lost output.
    intentional = 0 if report.get("hot_check") else sum(report.get(key, 0) for key in (
        "country_excluded", "protocol_excluded", "connectivity_excluded", "country_review_excluded",
        "purity_filter_excluded", "attribute_filter_excluded", "renamed_keyword_excluded", "chain_dependency_excluded",
        "exit_history_skipped", "fixed_exit_excluded", "exit_dedup_removed", "skipped_nodes"))
    if not new and (report.get('fixed_exit_excluded') or report.get('exit_history_skipped')):
        raise FetchError('guard', '出口筛选后无可发布节点，已保留原订阅')
    if report.get("early_finish") and not new:
        raise FetchError("guard", "提前结束后没有可发布的节点，已保留原订阅")
    empty_by_filter = intentional > 0 and new == 0
    if new == 0 and not empty_by_filter:
        raise FetchError("guard", "new output has 0 proxies, not publishing")
    if (prev is not None and prev >= GUARD_MIN_PREVIOUS
            and new + intentional < prev * GUARD_MIN_RATIO):
        raise FetchError(
            "guard", f"new output has {new} proxies vs {prev} published "
            f"(< {int(GUARD_MIN_RATIO * 100)}%), not publishing — "
            "keep the last good file; check the sources")
    # Protect non-empty previous 🎯 纯净优选 group from unexpectedly collapsing to REJECT.
    if (cfg.data.get("purity_enabled", True)
            and cfg.purity_attr_mode != "exit_only"
            and not report.get("purity_filter_excluded")
            and not report.get("attribute_filter_excluded")
            and Path(cfg.output_path).exists()):
        try:
            prev_doc = yaml.safe_load(Path(cfg.output_path).read_text(encoding="utf-8")) or {}
            prev_lp = next((g for g in prev_doc.get("proxy-groups") or [] if g.get("name") == "🎯 纯净优选"), None)
            new_lp = next((g for g in doc.get("proxy-groups") or [] if g.get("name") == "🎯 纯净优选"), None)
            prev_members = [m for m in (prev_lp or {}).get("proxies") or [] if m != "REJECT"]
            new_members = [m for m in (new_lp or {}).get("proxies") or [] if m != "REJECT"]
            if prev_members and new_lp is not None and not new_members and new > 0:
                report["low_purity_group_collapsed_warning"] = True
                log.warning("guard: 🎯 纯净优选 collapsed from %d members to REJECT", len(prev_members))
        except Exception:  # noqa: BLE001 - advisory check on old file
            pass


def _verified_exit(record):
    if record.get("exit_unverified") or not (record.get("fixed_exit") or record.get("dynamic_exit_passed")):
        return None
    return public_ip(record.get("exit_ip"))


def _racknerd_display(name, record):
    primary = _verified_exit(record)
    address = public_ipv4(record.get("display_ipv4"))
    if address:
        country = valid_country_code(record.get("display_country"))
        if not country and address == primary:
            country = record.get("country")
    else:
        address = primary
        country = record.get("country") if primary else None
    label = published_exit_name(racknerd_name(name), country, offline_racknerd=not address)
    score = record.get("score")
    if address and address == primary and type(score) is int and 0 <= score <= 100:
        source = "Q" if record.get("score_source") == "ipquery_fallback" else ""
        label = f"{source}{score}% {label}"
    return f"{label} {address}" if address else label


def include_racknerd(doc, nodes, report, records=None):
    groups = doc['proxy-groups']
    used = {item['name'] for item in doc['proxies'] + groups}
    for node in nodes:
        proxy = dict(node)
        proxy.pop('dialer-proxy', None)
        name = proxy["name"]
        if records is not None:
            name = _racknerd_display(name, records.get(dedup_key(node), {}))
        proxy['name'] = unique_name(name, used)
        used.add(proxy['name'])
        doc['proxies'].append(proxy)
    names = [proxy['name'] for proxy in doc['proxies'] if is_racknerd(proxy)]
    if not names:
        return
    targets = [group for group in groups if '自建' in group['name'] and group['type'] == 'select']
    if not targets:
        targets = [group for group in groups if '手动选择' in group['name'] and group['type'] == 'select']
    if not targets:
        targets = [group for group in groups if group['name'].casefold() == 'all' and group['type'] == 'select']
    for group in targets:
        members = group.get('proxies', [])
        group['proxies'] = list(dict.fromkeys(([] if members == ['REJECT'] else members) + names))
    report.update(racknerd_kept=len(names), proxies_out=len(doc['proxies']))
    report['front_or_ordinary'] = report.get('front_or_ordinary', 0) + len(nodes)


def published_fronts(
    doc,
    *,
    backend_keywords: tuple[str, ...] | list[str] = DEFAULT_BACKEND_KEYWORDS,
    backend_keys: set[str] | frozenset[str] | None = None,
):
    proxies = doc["proxies"]
    groups = {group["name"]: group for group in doc.get("proxy-groups", [])}
    fronts = tested_fronts(proxies, backend_keywords=backend_keywords, backend_keys=backend_keys)
    targets = {p.get("dialer-proxy") for p in proxies
               if is_backend(p, backend_keywords, backend_keys) and not is_udp(p)}
    if targets - set(fronts) - groups.keys():
        raise FetchError("chain", "现有后置节点缺少有效前置，请先完成一轮检测")
    if targets & groups.keys():
        marked = [p["name"] for p in proxies
                  if not is_backend(p, backend_keywords, backend_keys) and FRONT_MARKER_RX.search(p["name"])]
        for name, group in groups.items():
            if CURRENT_FRONT_KEYWORD in name:
                fronts.extend(member for member in group.get("proxies", []) if member in marked)
        fronts.extend(marked)
    return list(dict.fromkeys(fronts))


def bind_front_group(
    doc,
    front_group,
    fronts,
    *,
    backend_keywords: tuple[str, ...] | list[str] = DEFAULT_BACKEND_KEYWORDS,
    backend_keys: set[str] | frozenset[str] | None = None,
):
    stats = inject_dialer(doc["proxies"], front_group,
                          backend_keywords=backend_keywords, backend_keys=backend_keys)
    if not stats["backend_tcp_injected"]:
        return stats
    groups = {group["name"]: group for group in doc["proxy-groups"]}
    if front_group not in groups:
        if not fronts:
            raise FetchError("chain", "缺少可用前置，无法生成前置分组")
        doc["proxy-groups"].append({"name": front_group, "type": "select", "proxies": fronts})
        return stats
    backends = {p["name"] for p in doc["proxies"] if p.get("dialer-proxy") == front_group}
    pending, seen = [front_group], set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        members = groups[name].get("proxies", [])
        if backends.intersection(members):
            raise FetchError("chain", f"前置分组引用后置节点形成循环：{name}")
        pending.extend(member for member in members if member in groups)
    return stats


async def _write_output(cfg: Config, doc: dict) -> None:
    """Write the doc to a temp file, validate it with ``mihomo -t``,
    and atomically replace the published file. A config Clash Verge
    rejects must never overwrite the last good file. If the binary
    is missing entirely, warn and skip validation rather than
    blocking. Raises FetchError("validate", ...) on a failed check.

    The temp file lives next to config.json, NOT in the web root:
    OpenResty serves the output directory statically, and a
    half-written or rejected candidate must never be downloadable.
    It is always removed on failure."""
    if any(not is_racknerd(proxy) and not has_exit_label(str(proxy.get("name", "")))
           for proxy in doc.get("proxies", [])):
        raise FetchError("validate", "存在缺少有效地区旗帜或出口未知标识、或含多个旗帜的节点，请先执行完整检测")
    errors = cfg.output_path_errors()
    if errors:
        raise FetchError("write", "; ".join(errors))
    out_path = Path(cfg.output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = cfg.path.parent / "output.tmp.yaml"
    mihomo_bin = cfg.data.get("mihomo_bin") or "mihomo"
    workdir = cfg.data.get("mihomo_workdir") or "/opt/clash-merge-service/mihomo"

    def _validate() -> subprocess.CompletedProcess:
        # Limit Go heap growth inside the Linux 512 MiB service cgroup as well.
        return run_process(
            [mihomo_bin, "-t", "-f", str(tmp), "-d", workdir],
            timeout=120, env={**os.environ, "GOMEMLIMIT": "128MiB", "GOGC": "50"})

    try:
        # Validate exactly the names and references seen by subscription clients.
        client_doc = subscription_document(doc, show_risk_score(cfg))
        tmp.write_text(dump_mihomo(client_doc, width=100000), encoding="utf-8")
        try:
            res = await asyncio.to_thread(_validate)
        except FileNotFoundError:
            log.warning("pipeline: mihomo binary %r not found, "
                        "skipping -t validation", mihomo_bin)
        except subprocess.TimeoutExpired as exc:
            output = exc.stdout or exc.stderr or "no validator output"
            if isinstance(output, bytes):
                output = output.decode("utf-8", errors="replace")
            raise FetchError("validate", f"mihomo configuration validation timed out after 120s; {output[-500:]}") from exc
        else:
            if res.returncode != 0:
                tail = ((res.stderr or "") + (res.stdout or ""))[-500:]
                raise FetchError("validate",
                                 f"mihomo -t failed: {tail.strip()}")
            log.info("pipeline: mihomo -t passed for new output")
        if STOPPING.is_set():
            raise FetchError("write", "application is shutting down; output preserved")
        # Reapply needs the original matching keywords and chain labels.
        tmp.write_text(dump_mihomo(doc, width=100000), encoding="utf-8")
        try:
            os.replace(tmp, out_path)
        except OSError:
            # Different filesystem (EXDEV): copy next to the target
            # first, then rename there, so the swap stays atomic.
            staged = out_path.with_name("." + out_path.name + ".staged")
            shutil.copyfile(tmp, staged)
            os.replace(staged, out_path)
    finally:
        tmp.unlink(missing_ok=True)


async def reapply_rules(cfg: Config, state: ServiceState) -> dict:
    """Re-apply the CURRENT ini to the CURRENT published file, without
    re-testing purity. For when the user edits the ini on gist and
    does not want to wait for the next hourly round.

    Refresh score prefixes from local history for the published nodes.
    Only a full round can restore nodes removed by earlier filters.
    No WeChat notification: this is a manual admin action and the
    result is shown on the admin page (last_run, kind="reapply").
    The hourly schedule (next_run) is untouched.
    Never raises for pipeline failures — they are recorded in the
    report."""
    if not state.lock.acquire(blocking=False):
        state.runs_skipped_overlap += 1
        return {"ok": False, "skipped_overlap": True,
                "error": "a round is already running"}
    state.running = True
    started = time.time()
    report: dict = {"kind": "reapply", "started_at": _now_cst(),
                    "ok": False}
    state.progress = RunProgress()
    state.progress.update(phase="重新应用规则")
    step_timer = StepTimer()
    recorder = DecisionRecorder(cfg, kind="reapply")
    publish_ver: str | None = None
    step = "load"
    step_timer.start(step)
    try:
        out_path = Path(cfg.output_path)
        if not out_path.exists():
            raise FetchError("load", "no published file yet — "
                             "run a full round first")
        doc = yaml.safe_load(out_path.read_text(encoding="utf-8")) or {}
        proxies = doc.get("proxies") or []
        if not proxies:
            raise FetchError("load", "published file has no proxies")
        for proxy in proxies:
            proxy.pop("_backend_source", None)
        backend_keywords = tuple(cfg.backend_keywords)
        # Published names contain generated labels which may match a keyword.
        # A node referenced by a tested chain was a front in the original round.
        pinned_names = {p["dialer-proxy"] for p in proxies if not is_udp(p) and has_dialer(p)}
        static_keys = {dedup_key(p) for p in proxies
                       if p["name"] not in pinned_names and is_static(p, backend_keywords)}
        backend_keys = static_keys | {
            dedup_key(p) for p in proxies if not is_udp(p) and has_dialer(p)
        }
        backend_keywords = ()
        report["proxies_in"] = len(proxies)
        racknerd = [proxy for proxy in proxies if is_racknerd(proxy) and proxy['name'] not in pinned_names]
        standalone = {proxy['name'] for proxy in racknerd}
        proxies = doc['proxies'] = [proxy for proxy in proxies if proxy['name'] not in standalone]
        fronts = published_fronts(doc, backend_keywords=backend_keywords, backend_keys=backend_keys)

        step = "fetch-ini"
        step_timer.start(step)
        async with make_client(timeout=60, cfg=cfg) as client:
            ini_text, ini = await _fetch_ini(cfg, client, report)
            # Standalone RackNerd nodes also participate in the subscription's score refresh.
            all_proxies = proxies + racknerd
            records = published_scores(cfg, all_proxies)
            stripped = [dict(proxy, name=strip_score_prefix(proxy["name"])) for proxy in all_proxies]
            prefix_settings = (
                {**cfg.data, "purity_enabled": False}
                if cfg.purity_attr_mode == "exit_only" else cfg.data
            )
            prefixed, stats = prefix_purity_names(stripped, records, settings=prefix_settings,
                                                   reserved={group.name for group in ini.groups})
            renamed, racknerd = prefixed[:len(proxies)], prefixed[len(proxies):]
            report.update(stats)
            mapping = {old["name"]: new["name"] for old, new in zip(proxies, renamed)}
            original_keys = {p["name"]: dedup_key(p) for p in proxies}
            pinned = {dedup_key(p): original_keys[p["dialer-proxy"]] for p in proxies
                      if p.get("dialer-proxy") in original_keys and not is_udp(p)}
            fronts = [mapping[name] for name in fronts]
            step = "convert"
            step_timer.start(step)
            doc, cstats = await converter_mod.convert(renamed, ini_text,
                                                      client)
        report.update(cstats)

        step = "dialer-proxy"
        step_timer.start(step)
        front_group = front_group_from_ini(ini)
        report["dialer_front_group"] = front_group
        published_names = {p["name"] for p in doc["proxies"]
                           if not is_backend(p, backend_keywords, backend_keys)}
        fronts = [name for name in fronts if name in published_names]

        step = "low-purity-group"
        step_timer.start(step)
        scores = (
            {} if cfg.purity_attr_mode == "exit_only"
            else {proxy["name"]: records[dedup_key(proxy)].get("score") for proxy in doc["proxies"]}
        )
        report.update(add_low_purity_group(doc, doc["proxies"], scores))
        if cfg.purity_attr_mode == "dual_track" and cfg.data.get("attribute_group_enabled", False):
            from app.attribute_store import get_attributes_for_ip
            attr_by_name: dict[str, dict] = {}
            for proxy in doc["proxies"]:
                rec = records.get(dedup_key(proxy), {})
                name = str(proxy.get("name", ""))
                tail = name.rsplit(" ", 1)[-1] if " " in name else ""
                exact_ip = public_ip(rec.get("exit_ip")) or public_ip(tail)
                saved_attr = get_attributes_for_ip(cfg.path.parent, exact_ip) if exact_ip else None
                if saved_attr and saved_attr.get("status") in ("valid", "partial"):
                    attr_by_name[name] = saved_attr
            report.update(add_attribute_group(doc, doc["proxies"], attr_by_name, cfg))
        report.update(fill_current_front_groups(doc, ini, fronts))
        report["backend_groups_filled"] = fill_backend_groups(
            doc, doc["proxies"], backend_keywords=backend_keywords, backend_keys=backend_keys)
        report.update(bind_front_group(
            doc, front_group, fronts, backend_keywords=backend_keywords, backend_keys=backend_keys))
        surviving_fronts = {dedup_key(p): p["name"] for p in doc["proxies"] if p["name"] in published_names}
        for proxy in doc['proxies']:
            target = pinned.get(dedup_key(proxy))
            if target is not None:
                if target not in surviving_fronts:
                    raise FetchError("chain", "已发布后置的实测前置被过滤，请重新检测")
                proxy["dialer-proxy"] = surviving_fronts[target]
        include_racknerd(doc, racknerd, report)
        report.update(ensure_ipv6_entries(doc))

        step = "write"
        step_timer.start(step)
        await _write_output(cfg, doc)
        report["output_path"] = str(out_path)
        report["static_nodes_out"] = sum(dedup_key(p) in static_keys for p in doc["proxies"])
        report["ordinary_nodes_out"] = report["front_or_ordinary"]

        report["ok"] = True
        report["duration_seconds"] = round(time.time() - started, 1)
        report["finished_at"] = _now_cst()
        publish_ver = _publish_version(out_path)
        groups_by_name = _assigned_groups_by_name(doc)
        client_names = subscription_names(doc, show_risk_score(cfg))
        for p in doc.get("proxies", []):
            key = dedup_key(p)
            front_key = pinned.get(key)
            recorder.record_winner(
                dict(p, name=client_names[p["name"]]), records.get(key, {}),
                assigned_groups=groups_by_name.get(str(p.get("name", "")), []),
                front_config_id=hashlib.sha256(front_key.encode()).hexdigest() if front_key else None,
            )
    except FetchError as e:
        report.update({"ok": False, "failed_step": e.step,
                       "error": e.reason, "finished_at": _now_cst(),
                       "duration_seconds": round(time.time() - started, 1)})
        log.error("reapply failed at %s: %s", e.step, e.reason)
    except Exception as e:  # noqa: BLE001 - any failure keeps last good file
        report.update({"ok": False, "failed_step": step,
                       "error": str(e)[:500], "finished_at": _now_cst(),
                       "duration_seconds": round(time.time() - started, 1)})
        log.exception("reapply failed at %s", step)
    finally:
        step_timer.finish()
        report["step_timings"] = step_timer.snapshot()
        recorder.flush(report, ok=bool(report.get("ok")), publish_version=publish_ver)
        state.running = False
        state.lock.release()
        state.last_run = report
        state.last_error = "" if report["ok"] else (
            f"{report.get('failed_step')}: {report.get('error')}")
        persist_state(cfg, state)
    return report


async def run_pipeline(cfg: Config, state: ServiceState, *, manual: bool = False) -> dict:
    """Run one full round. Returns a report dict. Never raises for
    pipeline failures — they are recorded in the report and notified."""
    if not manual and not in_execution_window(cfg):
        if not state.running:
            reschedule(state, cfg)
        return {"ok": False, "outside_execution_window": True,
                "next_run": state.next_run, "error": "当前不在任务执行时段内"}
    if not state.lock.acquire(blocking=False):
        state.runs_skipped_overlap += 1
        log.warning("pipeline: previous round still running, skipped this trigger")
        return {"ok": False, "skipped_overlap": True,
                "error": "previous round still running"}
    state.running = True
    state.runs_started += 1
    # A settings save during a round applies to the NEXT full round.
    live_cfg = cfg
    cfg = Config(data=copy.deepcopy(cfg.data), path=cfg.path)
    started = time.time()
    rounds = cfg.data.get("connectivity_rounds", 3) if cfg.connectivity_enabled else 0
    state.progress = RunProgress(state.last_run, rounds, cfg.purity_workers)
    review = Review()
    report: dict = {"started_at": _now_cst(), "ok": False,
                    "connectivity_enabled": cfg.connectivity_enabled,
                    "purity_enabled": cfg.data.get("purity_enabled", True),
                    "purity_filter_enabled": cfg.data.get("purity_filter_enabled", False),
                    "purity_threshold": cfg.data.get("purity_threshold", 15)}
    step_timer = StepTimer()
    run_kind = "exit_only" if cfg.purity_attr_mode == "exit_only" else "full"
    recorder = DecisionRecorder(cfg, kind=run_kind, mode=cfg.purity_attr_mode)
    publish_ver: str | None = None
    exit_decisions: dict[str, dict] = {}
    precheck_chain_cids: set[str] = set()
    purity_ref: dict = {}
    backend_keywords = tuple(cfg.backend_keywords)
    step = "country-filter"
    step_timer.start(step)
    try:
        previous_routes = await asyncio.to_thread(recorder.previous_winner_routes)
        prev_winners = set(previous_routes)
        report["included_countries"] = cfg.included_countries
        report["exit_verification"] = cfg.data.get("exit_verification", "strict")
        report["exit_policy"] = cfg.data.get("exit_policy", "subnet")
        report["exit_dedup_enabled"] = cfg.data.get("exit_dedup_enabled", True)
        included_countries = set(report["included_countries"])
        step = "fetch"
        step_timer.start(step)
        subs = cfg.enabled_subscriptions
        report["sources_total"] = len(subs)
        if not subs:
            raise FetchError("fetch", "no enabled subscriptions in config")
        async with make_client(timeout=60, cfg=cfg) as client:
            # Sources are fetched concurrently (one slow airport no
            # longer serializes the rest); results keep config order.
            results = await state.progress.run_step(asyncio.gather(
                *(fetch_subscription(s["url"], client, sub_id=s.get("id"),
                                     min_nodes_override=state.source_minimum(s, client.merge_min_nodes),
                                     allow_cache_fallback=True)
                  for s in subs),
                return_exceptions=True))
            fetched: list[tuple[str, list[dict]]] = []
            failed: list[dict] = []
            backend_keys: set[str] = set()
            static_keys: set[str] = set()
            front_required: set[tuple[str, str]] = set()
            for s, res in zip(subs, results):
                if isinstance(res, BaseException):
                    if not isinstance(res, Exception):
                        raise res  # CancelledError etc.: do not swallow
                    # Per-source tolerance: skip this source, keep going
                    # with the rest. The URL + reason go into the report
                    # (admin page shows them; the WeChat notification
                    # only ever shows the counts, never the address).
                    reason = (res.reason if isinstance(res, FetchError)
                              else f"{type(res).__name__}: {res}"[:300])
                    failed.append({"id": s.get("id"), "name": s.get("name"), "url": s["url"], "error": reason})
                    log.warning("fetch: source %s failed, skipping: %s", s.get("id"), reason)
                    continue
                nodes = []
                for raw in res:
                    proxy = dict(raw)
                    proxy.pop("_backend_source", None)
                    # An imported target requests a chain, never supplies the tested front.
                    needs_front = s.get("backend") is True or has_dialer(proxy)
                    proxy.pop("dialer-proxy", None)
                    keyword_match = is_static(proxy, backend_keywords)
                    if keyword_match:
                        static_keys.add(dedup_key(proxy))
                    if not is_udp(proxy) and (needs_front or keyword_match or is_http(proxy)):
                        key = dedup_key(proxy)
                        front_required.add((s.get("id", "?"), key))
                        if needs_front:
                            backend_keys.add(key)
                    nodes.append(proxy)
                fetched.append((s.get("id", "?"), nodes))
                if s.get("id") and client.merge_routes.get(s["url"]) != "cache-fallback":
                    state.record_count(s, len(res))
                log.info("fetch: %s -> %d nodes", s.get("id"), len(res))
            report["sources_ok"] = len(fetched)
            report["sources_failed"] = failed
            report["source_routes"] = [
                {"id": s.get("id"), "route": client.merge_routes.get(s["url"], "failed"),
                 "ua_fallback": s["url"] in client.merge_ua_fallbacks}
                for s in subs
            ]
            cache_fallbacks = client.merge_cache_fallbacks
            if cache_fallbacks:
                report["sources_cache_fallback"] = list(cache_fallbacks)
            if not fetched:
                report["total_in"] = 0
                raise FetchError(
                    "fetch",
                    "all %d subscription sources failed: %s"
                    % (len(subs), "; ".join(f["error"] for f in failed)))

            step = "merge"
            step_timer.start(step)
            # S6: nodes the admin entered directly, or fetched from a local
            # URL, may legitimately point at this box (e.g. a local proxy on
            # Windows); only remote providers' nodes are checked.
            from app.fetcher import internal_host
            from app.mcii import fingerprint as mcii_fingerprint
            from app.node_links import is_node_source
            import httpx as _httpx
            trusted = set()
            source_meta: dict[str, dict] = {}
            for s in subs:
                sid = s.get("id", "?")
                url = s.get("url", "")
                if mcii_fingerprint(url):
                    source_meta[sid] = {"source_type": "mcii", "source_origin": "upstream_mcii"}
                elif is_node_source(url):
                    source_meta[sid] = {"source_type": "nodes", "source_origin": "local_measured"}
                else:
                    source_meta[sid] = {"source_type": "subscription", "source_origin": "local_measured"}
                try:
                    local = is_node_source(url) or internal_host(_httpx.URL(url).host)
                except _httpx.InvalidURL:
                    local = False
                if local:
                    trusted.add(sid)
            source_ids = {}
            racknerd = [proxy for _, nodes in fetched for proxy in nodes if is_racknerd(proxy)]
            recorder.record_source_refs(fetched, source_meta=source_meta, front_required=front_required)
            fetched = [(source, [proxy for proxy in nodes if not is_racknerd(proxy)]) for source, nodes in fetched]
            merged, mstats = merge_proxies(fetched, trusted=trusted, included_countries=included_countries,
                                          source_ids=source_ids, review=review)
            report.update(mstats)
            report['total_in'] += len(racknerd)
            rejected = report['rejections'] = report.pop('initial_rejections')
            protocols_seen = {str(p.get("type", "")).lower() for p in merged}
            report["protocols_seen"] = sorted(protocols_seen)

            step = "fetch-ini"
            step_timer.start(step)
            ini_text, ini = await state.progress.run_step(_fetch_ini(cfg, client, report))
            step = "prefilter"
            step_timer.start(step)
            to_test, pre_excluded = apply_exclude(
                merged, ini,
                name_of=lambda p: normalize_name(str(p.get("name", "")), None))
            report["prefilter_excluded"] = pre_excluded
            report["prefilter_kept"] = len(to_test)
            report["prefilter_excluded_names"] = review.removed('关键词初筛', merged, to_test)
            log.info("prefilter: %d nodes in, %d excluded by "
                     "exclude_remarks, %d to test",
                     len(merged), pre_excluded, len(to_test))

            # Optional user front joins the same verification pool; it is never trusted unchecked.
            custom_front_key = None
            if cfg.check_front_enabled and cfg.check_front:
                front = copy.deepcopy(cfg.check_front)
                front.pop("_backend_source", None)
                front.pop("dialer-proxy", None)
                if dedup_key(front) not in {dedup_key(p) for p in to_test}:
                    custom_front_key = dedup_key(front)
                    country = country_from_name(str(front.get("name", "")))
                    location = (CC_TO_CN.get(country) or flag_for_cc(country)) if country else ""
                    label = (f"自定义 HTTP 后置 {location}" if is_http(front) else f"自定义检测前置 {location}").strip()
                    front["name"] = unique_name(label, {p["name"] for p in to_test})
                    to_test.append(front)
                    report["custom_front_added"] = 1
                    protocols_seen.add(str(front.get("type", "")).lower())
                    report["protocols_seen"] = sorted(protocols_seen)
            step = "protocol-filter"
            step_timer.start(step)
            excluded_protocols = set(cfg.data.get("excluded_protocols", []))
            report["protocol_input"] = len(to_test)
            rejected['关键词初筛'] = report['prefilter_excluded_names']
            eligible = [p for p in to_test if str(p.get("type", "")).lower() not in excluded_protocols]
            rejected['协议过滤'] = review.removed('协议过滤', to_test, eligible)
            report["protocol_excluded"] = len(to_test) - len(eligible)
            report["protocol_kept"] = len(eligible)
            report["excluded_protocols"] = sorted(excluded_protocols)
            to_test = eligible
            # Freeze roles before normalization, score prefixes and exit IPs change names.
            backend_keys.update(static_keys)
            backend_keys.update(dedup_key(p) for p in to_test if is_static(p, backend_keywords))
            chain_options = dict(backend_keywords=(), backend_keys=backend_keys)
            front_probes = []
            if any(is_backend(proxy, (), backend_keys) and not is_udp(proxy) for proxy in to_test):
                keys = {dedup_key(proxy) for proxy in to_test}
                names = {proxy['name'] for proxy in to_test}
                for proxy in racknerd:
                    if (is_backend(proxy, backend_keywords, backend_keys) or internal_server(str(proxy.get('server', '')))
                            or str(proxy.get('type', '')).lower() in excluded_protocols or dedup_key(proxy) in keys):
                        continue
                    name = unique_name(proxy['name'], names)
                    names.add(name)
                    keys.add(dedup_key(proxy))
                    front_probes.append(dict(proxy, name=name))
            full_interval = cfg.data.get("full_scan_interval_seconds", 0)
            periodic = (type(full_interval) is int and 300 <= full_interval <= 604800
                        and full_interval > cfg.interval_seconds)
            report.update(hot_check=False, hot_check_saved=0)
            if periodic and not failed and not cache_fallbacks and not report.get("ini_cached_fallback") and eligible:
                # Include source changes, names used by filters and per-node backend overrides.
                # Only the digest is persisted, never the inputs.
                settings = {k: v for k, v in cfg.data.items()
                            if k not in ("subscriptions", "wechat_webhook", "notify_enabled")}
                pool = sorted((config_id(p), p["name"], dedup_key(p) in backend_keys,
                               sorted(source_ids.get(dedup_key(p), ()))) for p in eligible + racknerd)
                inputs = json.dumps([settings, subs, ini_text, pool], sort_keys=True, ensure_ascii=False)
                recorder.scan_digest = hashlib.sha256(inputs.encode()).hexdigest()
                if not manual:
                    hot_ids = await asyncio.to_thread(recorder.hot_check_ids, full_interval)
                    if hot_ids and hot_ids <= {item[0] for item in pool}:
                        selected = [p for p in eligible if config_id(p) in hot_ids
                                    or dedup_key(p) == custom_front_key]
                        if selected:
                            to_test = selected
                            saved = len(eligible) - len(selected)
                            if not any(is_backend(p, (), backend_keys) and not is_udp(p)
                                       for p in selected):
                                saved += len(front_probes)
                                front_probes = []
                            report.update(hot_check=True, hot_check_saved=saved, hot_check_input=len(selected))
            step = "connectivity"
            step_timer.start(step)
            report["purity_workers"] = cfg.purity_workers
            checker = MihomoChecker(cfg)
            checker.custom_front_key = custom_front_key
            checker.exit_history = ExitHistory(cfg)
            checker.purity_cooldown = state.purity_cooldown
            checker.prev_winners = prev_winners
            checker.prev_front_map = {cid: front for cid, front in previous_routes.items() if front}
            checker.backend_keywords = ()
            checker.backend_keys = backend_keys
            checker.progress = state.progress.update
            checker.finish_requested = state.progress.finish_requested
            try:
                purity = await state.progress.run_step(asyncio.to_thread(checker.check_all, to_test + front_probes),
                                                       checker.cancel)
            finally:
                state.progress.end_checks()
                if isinstance(checker.summary, dict):
                    report.update(checker.summary)
            if report["hot_check"] and not purity:
                raise FetchError("guard", "主备快检未返回检测样本，已保留原订阅")
            if state.progress.finish_requested.is_set():
                total_nodes = len(to_test)
                tested = [proxy for proxy in to_test if dedup_key(proxy) in purity]
                rejected['提前结束未检测'] = review.removed('提前结束未检测', to_test, tested)
                to_test = tested
                report.update(early_finish=True, total_nodes=total_nodes, completed_nodes=len(to_test),
                              skipped_nodes=total_nodes - len(to_test))
                state.progress.update(phase="正在筛选已检测节点")
            site_stats = {}
            cn_attempted = 0
            for record in purity.values():
                stats = record.pop('exit_site_stats', {})
                cn_attempted += CN_SITES[0] in stats
                for url, counts in stats.items():
                    totals = site_stats.setdefault(url, {})
                    for status, count in counts.items():
                        totals[status] = totals.get(status, 0) + count
            report['exit_site_stats'] = site_stats
            report['cn_exit_attempted'] = cn_attempted
            step = "score-history"
            step_timer.start(step)
            purity = apply_history(cfg, to_test + [proxy for proxy in front_probes if dedup_key(proxy) in purity],
                                   purity, source_ids)
            purity_ref = purity
            for p in to_test + [proxy for proxy in front_probes if dedup_key(proxy) in purity]:
                rec = purity.get(dedup_key(p))
                if rec:
                    fk = rec.get("front_key")
                    front_chain = [hashlib.sha256(fk.encode("utf-8")).hexdigest()] if isinstance(fk, str) and fk else []
                    recorder.record_probe(p, rec, front_chain_cids=front_chain)
            report.update(cache_counts(cfg, purity))
            measured = sum(1 for r in purity.values() if r.get("measured"))
            report["purity_measured"] = measured
            report["purity_unscored_connected"] = sum(1 for r in purity.values()
                                                      if r.get("connected") and r.get("score") is None)
            report["purity_errors"] = score_issues(to_test, purity, "purity")
            report["purity_unmeasured"] = sum(record.get("score") is None for record in purity.values())
            report["purity_mismatched_exit_ip"] = sum(
                1 for r in purity.values()
                if r.get("measured") and r.get("match") is False)
            step = "availability"
            step_timer.start(step)
            candidates = [proxy for proxy in to_test if not purity[dedup_key(proxy)].get("exit_history_skipped")]
            if len(candidates) < len(to_test):
                rejected['历史动态出口预排除'] = review.removed('历史动态出口预排除', to_test, candidates)
            report["exit_history_kept"] = len(candidates)
            kept = candidates
            if cfg.connectivity_enabled:
                records = load_availability(cfg)
                _, astats = update_availability(cfg, records, candidates, purity)
                report.update(astats)
                kept, connectivity_stats = filter_connected(candidates, purity)
                report.update(connectivity_stats)
                report["connectivity_samples"] = [{"name": proxy["name"],
                    "successes": purity[dedup_key(proxy)].get("connectivity_successes", 0),
                    "attempts": purity[dedup_key(proxy)].get("connectivity_attempts", 0),
                    "samples_ms": purity[dedup_key(proxy)].get("connectivity_samples_ms", [])}
                    for proxy in candidates]
                report["connectivity_skip_keywords"] = cfg.connectivity_skip_keywords
                report["connectivity_skipped"] = [proxy["name"] for proxy in candidates
                                                  if purity[dedup_key(proxy)].get("connectivity_skipped")]
                # Standalone RackNerd nodes bypass the independent connectivity stage.
                report["connectivity_skipped"].extend(
                    proxy["name"] for proxy in racknerd if cfg.skips_connectivity(proxy))
                report["connectivity_skipped_count"] = len(report["connectivity_skipped"])
                rejected['连通性失败'] = review.removed('连通性失败', candidates, kept)
            else:
                report["connectivity_samples"] = []
            rejected.update({DYNAMIC: [], CHANGED: [], UNKNOWN: []})
            verified = []
            for proxy in kept:
                record = purity[dedup_key(proxy)]
                if record.get('fixed_exit') or record.get('dynamic_exit_passed') or record.get('exit_unverified'):
                    verified.append(proxy)
                else:
                    observed = '、'.join(record.get('observed_ips', [])) or record.get('connectivity_error') or '未获取有效公网 IP'
                    rejected[record.get('exit_rejection', UNKNOWN)].append(f"{proxy['name']} · {observed}")
                    review.add(record.get('exit_rejection', UNKNOWN), proxy)
            report.update(fixed_exit_kept=len(verified), fixed_exit_excluded=len(kept) - len(verified))
            report['exit_unverified_count'] = sum(bool(purity[dedup_key(proxy)].get('exit_unverified')) for proxy in verified)
            report['cn_exit_recovered'] = sum(bool(purity[dedup_key(proxy)].get('cn_exit_recovered'))
                                              for proxy in verified)
            step = "country-review"
            step_timer.start(step)
            kept, country_stats = filter_by_country(verified, purity, included_countries, custom_front_key)
            rejected['地区复核'] = review.removed('地区复核', verified, kept)
            report.update(country_stats)

            step = "purity-filter"
            step_timer.start(step)
            before = kept
            kept, filter_stats = filter_by_purity(cfg, kept, purity)
            rejected['纯净度过滤'] = review.removed('纯净度过滤', before, kept)
            report.update(filter_stats)

            step = "attribute-filter"
            step_timer.start(step)
            before = kept
            kept, attr_filter_stats = filter_by_attributes(cfg, kept, purity)
            if attr_filter_stats.get("attribute_filter_active"):
                rejected['出口属性筛选'] = review.removed('出口属性筛选', before, kept)
            report.update(attr_filter_stats)

            step = "normalize-names"
            step_timer.start(step)
            for proxy in kept:
                record = purity[dedup_key(proxy)]
                country = record.get("country") if _verified_exit(record) else None
                proxy["name"] = published_exit_name(proxy["name"], country)
            step = "renamed-filter"
            step_timer.start(step)
            before = kept
            kept, report["renamed_keyword_excluded"] = apply_exclude(kept, ini)
            rejected['改名后关键词'] = review.removed('改名后关键词', before, kept)
            report["renamed_keyword_kept"] = len(kept)
            step = "chain-filter"
            step_timer.start(step)
            active_keys = {purity[dedup_key(proxy)].get('front_key') for proxy in kept}
            active = [proxy for proxy in front_probes if dedup_key(proxy) in active_keys]
            for proxy in active:
                record = purity[dedup_key(proxy)]
                country = record.get("country") if _verified_exit(record) else None
                proxy["name"] = published_exit_name(racknerd_name(proxy["name"]), country)
                racknerd.remove(next(node for node in racknerd if dedup_key(node) == dedup_key(proxy)))
            candidates_with_active = kept + active
            report['chain_precheck_input'] = len(candidates_with_active)
            kept, _ = retain_chain_dependencies(candidates_with_active, purity, **chain_options)
            precheck_removed = review.removed('前置失效', candidates_with_active, kept)
            precheck_chain_cids = {config_id(p) for p in review.groups.get('前置失效', [])}
            rejected['前置失效'] = list(precheck_removed)
            precheck_excluded = len(rejected['前置失效'])
            report['chain_precheck_excluded'] = precheck_excluded
            report['chain_precheck_kept'] = len(kept)
            rejected[DUPLICATE] = []
            winners = kept
            if report['exit_dedup_enabled']:
                winners = best_per_exit(
                    [proxy for proxy in kept if not is_racknerd(proxy)],
                    purity,
                    rejected[DUPLICATE],
                    prev_winners=prev_winners,
                    decisions_out=exit_decisions,
                    dedup_mode=cfg.data.get("exit_dedup_mode", "exit_protocol"),
                    max_per_exit=cfg.data.get("exit_dedup_max_per_exit", 1),
                ) + active
            review.removed(DUPLICATE, kept, winners)
            report.update(exit_dedup_removed=len(rejected[DUPLICATE]), exit_dedup_kept=len(winners))
            kept, _ = retain_chain_dependencies(winners, purity, **chain_options)
            final_chain_removed = review.removed('前置失效', winners, kept)
            rejected['前置失效'].extend(final_chain_removed)
            report['chain_final_excluded'] = len(final_chain_removed)
            report['chain_dependency_excluded'] = len(rejected['前置失效'])
            report["chain_dependency_kept"] = len(kept)
            if report["hot_check"] and not kept:
                raise FetchError("guard", "主备快检后无可发布节点，已保留原订阅")

            step = "sort"
            step_timer.start(step)
            ordered = sort_by_purity(kept, purity)
            # Display names carry the measured purity score, e.g.
            # "5% 🇹🇼 日本02 三网高速"; unmeasured nodes keep their
            # (normalized) name.
            ordered, nstats = prefix_purity_names(ordered, purity, settings=cfg.data)
            report.update(nstats)

            step = "convert"
            step_timer.start(step)
            state.progress.update(phase="生成分组与规则")
            # Remote conversion fetches an external URL rather than ordered.
            # Filtering must consume this round's actual eligible nodes.
            doc, cstats = await state.progress.run_step(converter_mod.convert(ordered, ini_text, client))
            report["conversion_mode"] = "local_verified"
            report.update(cstats)

            step = "dialer-proxy"
            step_timer.start(step)
            # The front group name comes from the ini (see
            # front_group_from_ini) so renaming it on gist just works.
            front_group = front_group_from_ini(ini)
            report["dialer_front_group"] = front_group
            inject_dialer(doc["proxies"], front_group, **chain_options)
            pin_tested_chains(doc["proxies"], purity, **chain_options)

            step = "low-purity-group"
            step_timer.start(step)
            # Nodes with a measured score <= 15 (http nodes excluded)
            # go into 🎯 纯净优选 (select), which is also added to
            # 🚀 手动选择 and 🤖 国外AI. Scores are looked up by final
            # display name (dedup keys exclude names, so the lookup
            # survives renaming).
            scores_by_name = {}
            records_by_name = {}
            for p in ordered:
                rec = purity.get(dedup_key(p))
                name = str(p.get("name", ""))
                if rec:
                    records_by_name[name] = rec
                    if rec.get("score") is not None and rec.get("score_source") != "ipquery_fallback":
                        scores_by_name[name] = int(rec["score"])
            report.update(add_low_purity_group(doc, doc["proxies"],
                                               scores_by_name))
            report.update(add_attribute_group(doc, doc["proxies"],
                                              records_by_name, cfg))

            step = "output-names"
            step_timer.start(step)
            state.progress.update(phase="补充出口 IP 与校验输出")
            report.update(await state.progress.run_step(append_ipv4_names(doc, purity, **chain_options)))
            for proxy in doc['proxies']:
                record = purity.get(dedup_key(proxy), {})
                if report['exit_verification'] == 'optional' and record.get('exit_unverified'):
                    continue
                if not (record.get('fixed_exit') or record.get('dynamic_exit_passed')) or not proxy['name'].endswith(' ' + record['exit_ip']):
                    raise FetchError('output-names', '节点名称缺少本轮验证的出口 IP，已保留原订阅')
            pin_tested_chains(doc["proxies"], purity, **chain_options)
            fronts = tested_fronts(doc["proxies"], **chain_options)
            report.update(fill_current_front_groups(doc, ini, fronts))
            report["backend_groups_filled"] = fill_backend_groups(
                doc, doc["proxies"], **chain_options)
            report.update(bind_front_group(
                doc, front_group, fronts, **chain_options))
            report["tested_chains"] = pin_tested_chains(doc["proxies"], purity, **chain_options)
            include_racknerd(doc, racknerd, report, purity)
            report.update(ensure_ipv6_entries(doc))
            report["static_nodes_out"] = sum(dedup_key(p) in static_keys for p in doc["proxies"])
            report["ordinary_nodes_out"] = report["front_or_ordinary"]

            step = "guard"
            step_timer.start(step)
            if periodic and not doc.get("proxies") and (not eligible or report["hot_check"]):
                raise FetchError("guard", "没有可发布的候选节点，已保留原订阅")
            _guard_output(cfg, doc, report)

            step = "write"
            step_timer.start(step)
            await _write_output(cfg, doc)
            report["output_path"] = str(Path(cfg.output_path))
            publish_ver = _publish_version(Path(cfg.output_path))
            groups_by_name = _assigned_groups_by_name(doc)
            client_names = subscription_names(doc, show_risk_score(cfg))
            for p in doc.get("proxies", []):
                pk = dedup_key(p)
                pcid = config_id(p)
                rec = purity.get(pk, {})
                fk = rec.get("front_key")
                front_cid = hashlib.sha256(fk.encode("utf-8")).hexdigest() if isinstance(fk, str) and fk else None
                recorder.record_winner(
                    dict(p, name=client_names[p["name"]]), rec,
                    assigned_groups=groups_by_name.get(str(p.get("name", "")), []),
                    tie_meta=exit_decisions.get(pcid),
                    front_config_id=front_cid,
                )

        report["ok"] = True
        report["duration_seconds"] = round(time.time() - started, 1)
        report["finished_at"] = _now_cst()
    except RunCancelled:
        log.info("pipeline cancelled by administrator at %s", step)
        return {"ok": False, "cancelled": True}
    except FetchError as e:
        report.update({"ok": False, "failed_step": e.step,
                       "error": e.reason, "finished_at": _now_cst(),
                       "duration_seconds": round(time.time() - started, 1)})
        log.error("pipeline failed at %s: %s", e.step, e.reason)
    except Exception as e:  # noqa: BLE001 - any failure keeps last good file
        report.update({"ok": False, "failed_step": step,
                       "error": str(e)[:500], "finished_at": _now_cst(),
                       "duration_seconds": round(time.time() - started, 1)})
        log.exception("pipeline failed at %s", step)
    finally:
        step_timer.finish()
        report["step_timings"] = step_timer.snapshot()
        if not state.progress.cancel_requested.is_set():
            # Iterate in reverse insertion order so downstream rejections overwrite
            # early duplicates (e.g. "配置重复" from a second subscription) while
            # winners recorded above are never overwritten.
            for reason_label, proxies_list in reversed(list(review.groups.items())):
                base_stage_code = _STAGE_MAP.get(reason_label, "other")
                for p in proxies_list:
                    pk = dedup_key(p)
                    pcid = config_id(p)
                    rec = purity_ref.get(pk)
                    stage_code = (
                        "chain_precheck"
                        if base_stage_code == "chain_filter" and pcid in precheck_chain_cids
                        else base_stage_code
                    )
                    if stage_code == "exit_dedup" and pcid in exit_decisions:
                        dm = exit_decisions[pcid]
                        front_key = (rec or {}).get("front_key")
                        recorder.record_rejection(
                            p, stage_code, reason_label, record=rec,
                            front_config_id=hashlib.sha256(front_key.encode()).hexdigest() if front_key else None,
                            exit_group_key=dm.get("exit_group_key"),
                            standby_rank=dm.get("standby_rank"),
                            winner_config_id=dm.get("winner_config_id"),
                            tie_break_basis=dm.get("tie_break_basis"),
                        )
                    elif pcid not in recorder._decisions:
                        reason_text = (rec or {}).get("exit_rejection") if stage_code == "fixed_exit" else reason_label
                        recorder.record_rejection(p, stage_code, reason_text or reason_label, record=rec)
            recorder.flush(report, ok=bool(report.get("ok")), publish_version=publish_ver)
        if report.get('rejections') and not state.progress.cancel_requested.is_set():
            try:
                report['review_id'] = await asyncio.to_thread(review.save, cfg, report['rejections'])
            except Exception:
                log.exception('Failed to save rejected nodes for review')
        state.running = False
        state.lock.release()
        if not state.progress.cancel_requested.is_set():
            state.last_run = report
            state.last_error = "" if report["ok"] else f"{report.get('failed_step')}: {report.get('error')}"
        state.next_run = next_execution(live_cfg)
        report["interval_seconds"] = live_cfg.interval_seconds
        report["execution_start"] = live_cfg.data.get("execution_start", "08:00")
        report["execution_end"] = live_cfg.data.get("execution_end", "23:59")
        report["next_run"] = state.next_run
        report["subscription_url"] = subscription_url()
        report["v2rayn_subscription_url"] = subscription_url("v2rayn")
        persist_state(cfg, state)
        # A manual run moved next_run: let the scheduler re-read it.
        _wake_event().set()

    # Notify (master switch; success AND failure, never node-change alone).
    if cfg.notify_enabled and cfg.wechat_webhook:
        if report["ok"]:
            notices = []
            if report.get("sources_cache_fallback"):
                notices.append(f"本轮有 {len(report['sources_cache_fallback'])} 个订阅源使用了上次成功下载的节点。")
            if report.get("ini_cached_fallback") or report.get("base_cached_fallback"):
                notices.append("规则源下载失败，本轮沿用本地缓存的规则模板。")
            await send_wechat(cfg.wechat_webhook, "\n".join([*notices, success_text(report)]))
        else:
            await send_wechat(cfg.wechat_webhook, failure_text(
                str(report.get("failed_step", step)),
                str(report.get("error", "")), report))
    return report


def reschedule(state: ServiceState, cfg: Config, *, preserve_next: bool = False) -> None:
    if preserve_next:
        # Save-only keeps the pending round, unless its time violates the new window.
        # A running round will compute the next schedule itself when it finishes.
        if not state.running:
            state.next_run = normalize_next_run(cfg, state.next_run)
    else:
        state.next_run = next_execution(cfg)
    persist_state(cfg, state)
    # Wake the scheduler so it sleeps against the NEW next_run (an
    # interval shortened on /admin used to wait out the old delay).
    _wake_event().set()


async def scheduler_loop(cfg: Config, state: ServiceState) -> None:
    """Internal scheduler: sleep until next_run (or until reschedule()
    wakes it), then run. No cron. Never dies: any error in one
    iteration is logged and the loop carries on."""
    wake = _wake_event()
    while True:
        try:
            wake.clear()
            normalized = normalize_next_run(cfg, state.next_run)
            if normalized != state.next_run:
                state.next_run = normalized
                persist_state(cfg, state)
            nxt = datetime.strptime(state.next_run, "%Y-%m-%d %H:%M:%S").replace(tzinfo=CST)
            delay = (nxt - datetime.now(CST)).total_seconds()
            if delay > 0:
                try:
                    await asyncio.wait_for(wake.wait(), timeout=delay)
                    continue  # rescheduled: recompute against new next_run
                except asyncio.TimeoutError:
                    pass
            if state.running:
                # A manual run is in progress; its finally block sets
                # a fresh next_run. Re-check shortly.
                await asyncio.sleep(30)
                continue
            await run_pipeline(cfg, state)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - the scheduler must survive
            log.exception("scheduler: iteration failed, retrying in 60s")
            await asyncio.sleep(60)
