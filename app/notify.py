"""Enterprise WeChat notifications.

Rules (per spec):
- Master switch ``notify_enabled`` in config; off means no message
  is ever sent.
- When on: send on BOTH success and failure. Never send for a mere
  node-count/content change with no success/failure status.
- Failure messages name the step and the reason.
- Messages include filter settings, duration in minutes and the next schedule.
- The webhook URL is never logged.
"""
from __future__ import annotations

import logging

import httpx

from app.fetcher import make_client

log = logging.getLogger(__name__)


async def send_wechat(webhook: str, content: str) -> bool:
    if not webhook:
        return False
    try:
        async with make_client(timeout=30) as client:
            remaining = content.rstrip()
            while remaining:
                chunk = remaining.encode()[:2048].decode(errors='ignore')
                if len(chunk) < len(remaining) and '\n' in chunk:
                    chunk = chunk[:chunk.rindex('\n') + 1]
                resp = await client.post(webhook, json={'msgtype': 'text', 'text': {'content': chunk}})
                if resp.status_code != 200 or resp.json().get('errcode') != 0:
                    log.warning('notify: wechat delivery failed, HTTP %s', resp.status_code)
                    return False
                remaining = remaining[len(chunk):]
        return True
    except Exception as e:  # noqa: BLE001 - notification must not crash a run
        log.warning("notify: wechat send failed: %s", e)
        return False


def _hours(seconds) -> str:
    return f"{float(seconds or 0) / 3600:.2f}".rstrip("0").rstrip(".")


def _node_counts_text(report: dict) -> str:
    rows = []

    def add(label: str, key: str) -> None:
        value = report.get(key)
        if value is not None:
            rows.append(f"{label}：{value}")

    add("总加载节点", "total_in")
    add("地区名称初筛后", "country_kept")
    if report.get("internal_server_excluded"):
        add("排除内网地址后", "internal_server_kept")
    add("去重后", "dedup_kept")
    add("排除关键词后", "prefilter_kept")
    if report.get("custom_front_added"):
        add("加入自定义前置后", "protocol_input")
    add("排除协议后", "protocol_kept")
    add("历史动态出口预排除后", "exit_history_kept")
    add("连通性筛选后", "connectivity_passed")
    add('出口验证后', 'fixed_exit_kept')
    add("地区复核后", "country_review_kept")
    add("纯净度过滤后", "purity_filter_kept")
    if report.get("chain_dependency_excluded"):
        add("移除失效链路后", "chain_dependency_kept")
    if report.get("renamed_keyword_excluded"):
        add("改名后再次排除关键词", "renamed_keyword_kept")
    add("最终发布", "proxies_out")
    if groups := report.get('rejections'):
        rows.append('## 排除明细（完整名单见执行报告）')
        for reason, names in groups.items():
            example = ' '.join(names[0].split())[:60] if names else ''
            rows.append(f'{reason}：{len(names)}' + (f' · 例 {example}' if example else ''))
    return "## 各步节点数量\n" + ("\n".join(rows) if rows else "尚未开始节点处理") + "\n"


def _execution_text(report: dict) -> str:
    threshold = f"{float(report.get('purity_threshold', 15)):g}%"
    filtering = (f"开启（≤{threshold}）" if report.get("purity_filter_enabled")
                 else f"关闭（配置值：{threshold}）")
    return (
        f"纯净度过滤：{filtering}\n"
        f"执行间隔：{_hours(report.get('interval_seconds'))} 小时\n"
        f"执行时段：每天 {report.get('execution_start', '08:00')}–{report.get('execution_end', '23:59')}（北京时间）\n"
        f"下次执行时间：{report.get('next_run') or '待安排'}（北京时间）\n"
        f"本轮用时：{float(report.get('duration_seconds') or 0) / 60:.2f}".rstrip("0").rstrip(".") + " 分钟\n"
    )


def success_text(report: dict) -> str:
    ok = int(report.get('sources_ok', 0) or 0)
    total = int(report.get('sources_total', 0) or 0)
    partial = ""
    if total and ok < total:
        # Counts only — the failed addresses are on the admin page,
        # never in a WeChat message.
        partial = (f"注意：有 {total - ok} 个订阅源失败，已跳过，"
                   "失败地址见管理页\n")
    if report.get("early_finish"):
        partial += f"提前结束，已完成 {report['completed_nodes']}/{report['total_nodes']} 个节点，跳过 {report['skipped_nodes']} 个\n"
    connectivity = (f"本轮连通性：通过 {report.get('connectivity_passed', 0)} 个，排除 {report.get('connectivity_excluded', 0)} 个\n"
                    if report.get("connectivity_enabled", True) else "本轮仅用出口验证判断可用性，已关闭独立测速\n")
    return (
        "Clash 合并订阅：本次执行成功\n"
        f"订阅源：{ok}/{total} 个成功\n"
        f"{partial}"
        f"节点：合并 {report.get('total_in', 0)} 个，去重 {report.get('dedup_removed', 0)} 个，"
        f"最终 {report.get('proxies_out', 0)} 个\n"
        f"{_node_counts_text(report)}"
        f"{connectivity}"
        f"纯净度：实测 {report.get('purity_measured', 0)} 个，24 小时缓存命中 {report.get('purity_cache_hit', 0)} 个，无分数 {report.get('purity_unmeasured', 0)} 个\n"
        f"评分缓存：24 小时缓存命中 {report.get('cache_hit_nodes', 0)} 个节点，失败回退 {report.get('cache_fallback_nodes', 0)} 个节点\n"
        f"后置节点：{report.get('backend_total', 0)} 个\n"
        f"{_execution_text(report)}"
        f"Clash 地址：{report.get('subscription_url') or '未配置（请在服务环境中设置 CLASH_MERGE_PUBLIC_BASE）'}\n"
        f"v2rayN 地址：{report.get('v2rayn_subscription_url') or '未配置（请在服务环境中设置 CLASH_MERGE_PUBLIC_BASE）'}"
    )


def failure_text(step: str, reason: str, report: dict | None = None) -> str:
    return (
        "Clash 合并订阅：本次执行失败\n"
        f"失败步骤：{step}\n"
        f"原因：{reason}\n"
        f"{_node_counts_text(report) if report is not None else ''}"
        f"{_execution_text(report) if report is not None else ''}"
        "已保留上一次的 jay_filtered.yaml，未用不完整结果覆盖。"
    )
