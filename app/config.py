"""Persistent configuration.

Config lives in a single JSON file (default ``config.json`` next to the
repo root, override with env ``CLASH_MERGE_CONFIG``). It is NEVER
committed: real subscription URLs carry tokens and the webhook URL is
sensitive, so ``config.json`` is gitignored and only
``config.example.json`` (placeholders) is in the repo.

Admin credentials are NOT stored here. They come from the environment
(``ADMIN_USER`` / ``ADMIN_PASSWORD``, or ``ADMIN_PASSWORD_FILE``
pointing at a file containing the password) — see ``app/web.py``.
"""
from __future__ import annotations

import copy
import json
import math
import os
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from app.names import CC_TO_CN
from app.runtime import default_output_path, defaults_for_platform, output_root

# Upper bounds enforced by validate(). 8 mihomo instances already
# saturate a 2 GB VPS under MemoryMax=512M; a day is the longest
# sensible interval.
MAX_PURITY_WORKERS = 8
MAX_CONNECTIVITY_BATCH_SIZE = 500
MAX_INTERVAL_SECONDS = 86400
MAX_SKIP_KEYWORDS = 50
MAX_SKIP_KEYWORD_LENGTH = 64

# Published file name rules: plain name, .yaml, never the pipeline's temp file.
_OUTPUT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.yaml")
_RESERVED_OUTPUT_NAMES = {"output.tmp.yaml"}
_DEPRECATED_KEYS = ("linuxdo_purity_threshold", "cloudflare_enabled", "cloudflare_ig_enabled")

DEFAULTS: dict = {
    "subscriptions": [],
    "interval_seconds": 3600,
    "full_scan_interval_seconds": 0,
    "execution_start": "08:00",
    "execution_end": "23:59",
    "notify_enabled": True,
    "wechat_webhook": "",
    "ini_url": "https://gist.githubusercontent.com/jayzqj/da3509f0267cbc7c8d55fe74e522d0d2/raw/custom_whitelist_jay5.ini",
    "subconverter_base": "https://suburl.v1.mk/",
    "use_remote_subconverter": False,
    "merged_public_url": "",
    # Filled from the config location (see runtime.output_root); it is
    # NOT editable through the API, only in config.json, and must stay
    # inside the output directory.
    "output_path": "",
    "purity_enabled": True,
    "purity_filter_enabled": False,
    "purity_threshold": 15,
    "purity_info_url": "https://my.ippure.com/v1/info",
    "purity_workers": 1,
    "connectivity_enabled": True,
    "exit_policy": "subnet",
    "exit_verification": "strict",
    "exit_dedup_enabled": True,
    "purity_delay_screen": True,
    "purity_delay_url": "https://cp.cloudflare.com/generate_204",  # legacy field
    # Optional extra front candidate. It must pass the same tests as subscription nodes.
    "check_front": None,
    "check_front_enabled": False,
    "front_scope": "all",
    "front_countries": [],
    "front_keywords": [],
    "mihomo_bin": "mihomo",
    "mihomo_workdir": "/opt/clash-merge-service/mihomo",
    "mihomo_mixed_port": 7890,
    "mihomo_controller_port": 9090,
    "min_interval_seconds": 300,
    "fetch_proxy_url": "",
    "fetch_direct_fallback": True,
    # A subscription URL yielding fewer nodes counts as a failed source; 0 = no minimum.
    "min_nodes_per_subscription": 5,
    "connectivity_url": "https://cp.cloudflare.com/generate_204",
    "connectivity_timeout_ms": 10000,
    "connectivity_rounds": 3,
    "connectivity_batch_size": 50,
    "included_countries": [],
    "excluded_protocols": [],
    "connectivity_skip_keywords": ["racknerd"],
    # Dual-track purity x exit attributes & replay telemetry (Stage 1).
    "purity_attr_mode": "shadow",
    "attribute_ttl_hours": 24,
    "attribute_filter_enabled": False,
    "attribute_require_residential": False,
    "attribute_forbid_broadcast": False,
    "attribute_group_enabled": False,
    "decision_retention_runs": 30,
    "backend_keywords": ["静态"],
    "dynamic_exit_ttl_days": 7,
    "source_cache_ttl_hours": 48,
    "rule_cache_ttl_hours": 168,
    "exit_dedup_mode": "exit_protocol",
    "exit_dedup_max_per_exit": 1,
    "purity_keep_unscored_on_rate_limit": False,
    "check_dns_enabled": True,
    "shuffle_test_order": True,
}

# The dialer-proxy target group name — FALLBACK only. The ini
# governs the real name (see app/dialer.py::front_group_from_ini):
# the pipeline takes the ini's (single) 前置 group, so renaming it
# on gist just works. This constant is used only when the ini has
# zero or several 前置 groups.
FRONT_GROUP = "🚪 ISP链式前置分组"

# Node-name keywords that group matching depends on. Renaming must
# preserve them (see app/merge.py).
KEYWORDS = ["静态", "家宽", "IEPL", "racknerd"]


def default_config_path() -> Path:
    env = os.environ.get("CLASH_MERGE_CONFIG")
    if env:
        return Path(env)
    return Path(__file__).resolve().parent.parent / "config.json"


def mask_webhook(url: str) -> str:
    return "set" if url else ""


def mask_check_front(front) -> dict:
    """check_front for display/API: identity only, never secrets
    (password, uuid, token, private key)."""
    if not isinstance(front, dict):
        return {}
    return {"configured": True,
            "name": str(front.get("name", "")),
            "type": str(front.get("type", "")),
            "server": str(front.get("server", "")),
            "port": front.get("port", "")}


@dataclass
class Config:
    data: dict = field(default_factory=lambda: defaults_for_platform(DEFAULTS))
    path: Path = field(default_factory=default_config_path)

    def __post_init__(self) -> None:
        for deprecated in _DEPRECATED_KEYS:
            self.data.pop(deprecated, None)
        if self.data.get("purity_info_url") == "https://my.123169.xyz/v1/info":
            self.data["purity_info_url"] = DEFAULTS["purity_info_url"]
        if not self.data.get("output_path"):
            self.data["output_path"] = str(default_output_path(self.path))

    @classmethod
    def load(cls, path: Path | None = None) -> "Config":
        p = Path(path) if path else default_config_path()
        if p.exists():
            raw = json.loads(p.read_text(encoding="utf-8"))
            merged = defaults_for_platform(DEFAULTS)
            merged.update(raw)
            for deprecated in _DEPRECATED_KEYS:
                merged.pop(deprecated, None)
            return cls(data=merged, path=p)
        return cls(data=defaults_for_platform(DEFAULTS), path=p)

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(self.data, ensure_ascii=False, indent=2),
                       encoding="utf-8")
        os.replace(tmp, self.path)

    # -- accessors ------------------------------------------------------
    @property
    def subscriptions(self) -> list[dict]:
        return self.data.get("subscriptions", [])

    @property
    def enabled_subscriptions(self) -> list[dict]:
        return [s for s in self.subscriptions if s.get("enabled", True)]

    @property
    def interval_seconds(self) -> int:
        return int(self.data.get("interval_seconds", 3600))

    @property
    def notify_enabled(self) -> bool:
        return bool(self.data.get("notify_enabled", True))

    @property
    def wechat_webhook(self) -> str:
        return self.data.get("wechat_webhook", "")

    @property
    def ini_url(self) -> str:
        return self.data.get("ini_url", "")

    @property
    def subconverter_base(self) -> str:
        return (self.data.get("subconverter_base") or "https://suburl.v1.mk/").rstrip("/") + "/"

    @property
    def output_path(self) -> str:
        return self.data.get("output_path", "")

    @property
    def min_interval_seconds(self) -> int:
        return int(self.data.get("min_interval_seconds", 300))

    @property
    def purity_workers(self) -> int:
        try:
            return max(1, min(int(self.data.get("purity_workers", 1) or 1),
                              MAX_PURITY_WORKERS))
        except (TypeError, ValueError):
            return 1

    @property
    def connectivity_enabled(self) -> bool:
        return self.data.get("connectivity_enabled", True) is not False

    @property
    def connectivity_batch_size(self) -> int:
        size = self.data.get("connectivity_batch_size", DEFAULTS["connectivity_batch_size"])
        if type(size) is not int or not 1 <= size <= MAX_CONNECTIVITY_BATCH_SIZE:
            raise ValueError(f"连通性每批节点数须为 1–{MAX_CONNECTIVITY_BATCH_SIZE} 之间的整数")
        return size

    @property
    def included_countries(self) -> list[str]:
        countries = self.data.get("included_countries", [])
        if (not isinstance(countries, list) or len(countries) > len(CC_TO_CN)
                or any(not isinstance(code, str) or code not in CC_TO_CN for code in countries)):
            raise ValueError("保留国家或地区须为支持的两位大写代码列表")
        return list(dict.fromkeys(countries))

    @property
    def connectivity_skip_keywords(self) -> list[str]:
        """Lower-cased, non-empty keywords; malformed values mean none."""
        value = self.data.get("connectivity_skip_keywords", [])
        if not isinstance(value, list):
            return []
        return [k.strip().lower() for k in value if isinstance(k, str) and k.strip()]

    @property
    def backend_keywords(self) -> list[str]:
        value = self.data.get("backend_keywords", DEFAULTS["backend_keywords"])
        if not isinstance(value, list):
            return list(DEFAULTS["backend_keywords"])
        return [k.strip() for k in value if isinstance(k, str) and k.strip()]

    def skips_connectivity(self, proxy: dict) -> bool:
        name = str(proxy.get("name", "")).lower()
        return any(k in name for k in self.connectivity_skip_keywords)

    @property
    def check_front(self) -> dict | None:
        front = self.data.get("check_front")
        return front if isinstance(front, dict) else None

    @property
    def check_front_enabled(self) -> bool:
        return bool(self.data.get("check_front_enabled", False))

    @property
    def purity_attr_mode(self) -> str:
        mode = self.data.get("purity_attr_mode", "shadow")
        return mode if mode in ("shadow", "dual_track", "exit_only") else "shadow"

    @property
    def decision_retention_runs(self) -> int:
        value = self.data.get("decision_retention_runs", 30)
        if type(value) is not int:
            return 30
        return max(5, min(value, 200))

    # -- validation -----------------------------------------------------
    def output_path_errors(self) -> list[str]:
        """output_path must be a plain .yaml file directly inside
        runtime.output_root(): no traversal, no symlinked directory, no
        other location the service process could be tricked into writing."""
        raw = self.data.get("output_path")
        if not isinstance(raw, str) or not raw.strip():
            return ["output_path is empty"]
        root = output_root(self.path)
        hint = f"output_path 必须是 {root} 目录下的 .yaml 文件"
        path = Path(raw)
        if not path.is_absolute() or ".." in path.parts:
            return [hint + "（须为绝对路径，不能包含 ..）"]
        if not _OUTPUT_NAME.fullmatch(path.name) or path.name in _RESERVED_OUTPUT_NAMES:
            return [hint + "（文件名只能包含字母、数字、点、下划线和短横线）"]
        if root.is_symlink():
            return [hint + "（输出目录不能是符号链接）"]
        try:
            same_dir = path.parent.resolve() == root.resolve()
        except OSError:
            same_dir = False
        if not same_dir:
            return [hint]
        if path.is_symlink() or path.is_dir():
            return [hint + "（目标不能是符号链接或目录）"]
        return []

    def validate(self) -> list[str]:
        errors: list[str] = []
        for key, default in (("execution_start", "08:00"), ("execution_end", "23:59")):
            value = self.data.get(key, default)
            if not isinstance(value, str) or not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", value):
                errors.append(f"{key} 必须是 HH:MM 格式的时间（00:00–23:59）")
        if self.data.get("execution_start", "08:00") == self.data.get("execution_end", "23:59"):
            errors.append("执行时段的开始和结束时间不能相同；全天执行请设置 00:00–23:59")
        try:
            interval = int(self.data.get("interval_seconds", 3600))
        except (TypeError, ValueError):
            interval = 0
        if interval < self.min_interval_seconds:
            errors.append(
                f"interval_seconds must be >= {self.min_interval_seconds} "
                f"(a full purity round over ~270 nodes takes tens of minutes)")
        elif interval > MAX_INTERVAL_SECONDS:
            errors.append(
                f"interval_seconds must be <= {MAX_INTERVAL_SECONDS} (1 day)")
        full_interval = self.data.get("full_scan_interval_seconds", 0)
        if type(full_interval) is not int or (full_interval != 0 and not 300 <= full_interval <= 604800):
            errors.append("full_scan_interval_seconds 必须为 0 或 300 至 604800 之间的整数")
        try:
            workers = int(self.data.get("purity_workers", 1) or 1)
        except (TypeError, ValueError):
            workers = 0
        if not 1 <= workers <= MAX_PURITY_WORKERS:
            errors.append(
                f"purity_workers must be between 1 and {MAX_PURITY_WORKERS}")
        threshold = self.data.get("purity_threshold", 15)
        if (isinstance(threshold, bool)
                or not isinstance(threshold, (int, float))
                or not math.isfinite(threshold) or not 0 <= threshold <= 100):
            errors.append("纯净度预留必须是 0–100 之间的数字")
        min_nodes = self.data.get("min_nodes_per_subscription", 5)
        if (isinstance(min_nodes, bool) or not isinstance(min_nodes, int)
                or not 0 <= min_nodes <= 5000):
            errors.append("订阅源最少节点数必须是 0–5000 之间的整数")
        if (self.data.get("purity_filter_enabled", False)
                and not self.data.get("purity_enabled", True)):
            errors.append("开启纯净度过滤时必须同时启用纯净度检测")
        if (self.data.get("purity_attr_mode", "shadow") == "dual_track"
                and self.data.get("attribute_filter_enabled", False)
                and not self.data.get("purity_enabled", True)):
            errors.append("开启出口属性过滤时必须同时启用纯净度（IPPure）检测")
        front = self.data.get("check_front")
        if front is not None:
            if not isinstance(front, dict):
                errors.append("check_front must be a proxy object or null")
            else:
                for key in ("name", "type", "server", "port"):
                    if not front.get(key):
                        errors.append(f"check_front is missing {key}")
                # Security review S7: settable from the admin page, so bound it.
                if len(json.dumps(front, ensure_ascii=False, default=str)) > 8192:
                    errors.append("check_front 节点配置过大（上限 8192 字符）")
        if self.check_front_enabled and not isinstance(front, dict):
            errors.append("check_front_enabled is on but check_front is not "
                          "configured in config.json")
        for s in self.subscriptions:
            if "min_nodes" in s and (type(s["min_nodes"]) is not int or not 0 <= s["min_nodes"] <= 5000):
                errors.append(f"订阅源 {s.get('id', '?')} 的 min_nodes 必须是 0–5000 之间的整数")
            if "backend" in s and type(s["backend"]) is not bool:
                errors.append(f"订阅源 {s.get('id', '?')} 的 backend 必须是布尔值")
            url = (s.get("url") or "").strip()
            if not url:
                errors.append(f"subscription {s.get('id', '?')}: empty URL")
            else:
                from app.node_links import validate_source
                try:
                    validate_source(url)
                except ValueError as exc:
                    errors.append(f"subscription {s.get('id', '?')}: {exc}")
        if self.notify_enabled and not self.wechat_webhook:
            errors.append("notify_enabled is on but wechat_webhook is empty")
        # Security review S8: the WeChat webhook receives the success
        # notification, which contains the full subscription URL (token).
        # A mistyped plaintext URL would leak that token over http, so
        # require https when a webhook is set.
        if self.wechat_webhook and not re.fullmatch(r"https://\S+", self.wechat_webhook):
            errors.append("wechat_webhook 必须是 https 地址（通知含订阅 token，不能用明文地址）")
        if not self.ini_url.startswith("https://"):
            errors.append("ini_url must be an https URL")
        errors.extend(self.output_path_errors())
        proxy = self.data.get("fetch_proxy_url", "")
        verification = self.data.get("exit_verification", "strict")
        if verification not in ("strict", "relaxed", "optional"):
            errors.append("出口验证方式无效")
        if verification == "optional" and not self.connectivity_enabled:
            errors.append("不强制出口验证时必须开启独立连通性检测")
        if type(self.data.get("exit_dedup_enabled", True)) is not bool:
            errors.append("exit_dedup_enabled 必须是布尔值")
        if self.data.get('exit_policy', 'subnet') not in ('fixed', 'subnet', 'any'):
            errors.append('出口策略必须是 fixed、subnet 或 any')
        if type(self.data.get("connectivity_enabled", True)) is not bool:
            errors.append("connectivity_enabled 必须是布尔值")
        if not re.fullmatch(r"https?://\S+", str(self.data.get("connectivity_url", ""))):
            errors.append("连通性测试地址须为 http:// 或 https:// 地址")
        timeout = self.data.get("connectivity_timeout_ms", 10000)
        rounds = self.data.get("connectivity_rounds", 3)
        if type(rounds) is not int or rounds not in (3, 5):
            errors.append("连通性检测次数须为 3 或 5")
        try:
            self.connectivity_batch_size
        except ValueError as exc:
            errors.append(str(exc))
        try:
            self.included_countries
        except ValueError as exc:
            errors.append(str(exc))
        scope = self.data.get("front_scope", "all")
        countries = self.data.get("front_countries", [])
        keywords = self.data.get("front_keywords", [])
        if scope not in ("all", "country", "keyword"):
            errors.append("前置选择范围无效")
        if (not isinstance(countries, list) or (scope == "country" and not countries)
                or any(not isinstance(code, str) or code not in CC_TO_CN for code in countries)):
            errors.append("前置国家或地区须选择有效地区")
        if (not isinstance(keywords, list) or (scope == "keyword" and not keywords)
                or len(keywords) > MAX_SKIP_KEYWORDS
                or any(not isinstance(word, str) or not word.strip()
                       or len(word) > MAX_SKIP_KEYWORD_LENGTH for word in keywords)):
            errors.append("前置关键字须为非空字符串列表，最多 50 个，每个不超过 64 个字符")
        protocols = self.data.get("excluded_protocols", [])
        if not isinstance(protocols, list) or any(not isinstance(p, str) or not re.fullmatch(r"[a-z0-9-]{1,32}", p) for p in protocols):
            errors.append("排除协议须为协议名称列表")
        skip = self.data.get("connectivity_skip_keywords", [])
        if (not isinstance(skip, list) or len(skip) > MAX_SKIP_KEYWORDS
                or any(not isinstance(k, str) or not k.strip()
                       or len(k) > MAX_SKIP_KEYWORD_LENGTH for k in skip)):
            errors.append(f"跳过连通性的关键字须为非空字符串列表（最多 {MAX_SKIP_KEYWORDS} 个，"
                          f"每个不超过 {MAX_SKIP_KEYWORD_LENGTH} 个字符）")
        if type(timeout) is not int or not 1000 <= timeout <= 30000:
            errors.append("连通性超时必须为 1000–30000 毫秒")
        if proxy and not re.fullmatch(r"https?://\S+", proxy):
            errors.append("订阅拉取代理须为 http:// 或 https:// 地址，留空表示直连")
        attr_mode = self.data.get("purity_attr_mode", "shadow")
        if attr_mode not in ("shadow", "dual_track", "exit_only"):
            errors.append("purity_attr_mode 必须是 shadow、dual_track 或 exit_only")
        ttl = self.data.get("attribute_ttl_hours", 24)
        if type(ttl) is not int or not 1 <= ttl <= 720:
            errors.append("attribute_ttl_hours 必须是 1–720 之间的整数")
        for flag in ("attribute_filter_enabled", "attribute_require_residential",
                     "attribute_forbid_broadcast", "attribute_group_enabled"):
            if type(self.data.get(flag, False)) is not bool:
                errors.append(f"{flag} 必须是布尔值")
        retention = self.data.get("decision_retention_runs", 30)
        if type(retention) is not int or not 5 <= retention <= 200:
            errors.append("decision_retention_runs 必须是 5–200 之间的整数")
        b_keywords = self.data.get("backend_keywords", DEFAULTS["backend_keywords"])
        if (not isinstance(b_keywords, list) or len(b_keywords) > MAX_SKIP_KEYWORDS
                or any(not isinstance(k, str) or not k.strip()
                       or len(k) > MAX_SKIP_KEYWORD_LENGTH for k in b_keywords)):
            errors.append(f"backend_keywords 须为非空字符串列表（最多 {MAX_SKIP_KEYWORDS} 个，"
                          f"每个不超过 {MAX_SKIP_KEYWORD_LENGTH} 个字符）")
        dyn_ttl = self.data.get("dynamic_exit_ttl_days", 7)
        if type(dyn_ttl) is not int or not 0 <= dyn_ttl <= 365:
            errors.append("dynamic_exit_ttl_days 必须是 0–365 之间的整数")
        src_ttl = self.data.get("source_cache_ttl_hours", 48)
        if type(src_ttl) is not int or not 0 <= src_ttl <= 720:
            errors.append("source_cache_ttl_hours 必须是 0–720 之间的整数")
        rule_ttl = self.data.get("rule_cache_ttl_hours", 168)
        if type(rule_ttl) is not int or not 0 <= rule_ttl <= 720:
            errors.append("rule_cache_ttl_hours 必须是 0–720 之间的整数")
        dedup_mode = self.data.get("exit_dedup_mode", "exit_protocol")
        if dedup_mode not in ("exit_protocol", "entry_subnet"):
            errors.append("exit_dedup_mode 必须是 exit_protocol 或 entry_subnet")
        max_per_exit = self.data.get("exit_dedup_max_per_exit", 1)
        if type(max_per_exit) is not int or not 1 <= max_per_exit <= 10:
            errors.append("exit_dedup_max_per_exit 必须是 1–10 之间的整数")
        for flag in ("purity_keep_unscored_on_rate_limit", "check_dns_enabled", "shuffle_test_order"):
            if type(self.data.get(flag, DEFAULTS[flag])) is not bool:
                errors.append(f"{flag} 必须是布尔值")
        return errors

    def public_view(self) -> dict:
        """Config as returned from the admin API (login required).

        Subscription URLs are shown IN FULL, including tokens, because
        the user asked for it (2026-11-12): the admin page is only
        reachable after HTTP Basic login as the admin user, so the
        full addresses are only visible to the admin. The Enterprise
        WeChat webhook is still never echoed (shown only as "set"/"").
        """
        view = copy.deepcopy(self.data)
        view["wechat_webhook"] = mask_webhook(view.get("wechat_webhook", ""))
        # The check front carries its node's password: never echo it.
        view["check_front"] = mask_check_front(view.get("check_front"))
        return view

    def new_subscription_id(self) -> str:
        return "sub-" + uuid.uuid4().hex[:8]
