"""Current-round validation with optional independent connectivity sampling.

TCP backend nodes use the same verified front during checks and publication.
"""
from __future__ import annotations

import copy
import inspect
import logging
import ipaddress
import os
import queue
import shutil
import subprocess
import time
import secrets
import socket
import statistics
import tempfile
import threading
from collections import Counter, deque
from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit
from curl_cffi import CurlOpt, requests as curl_requests
from app.config import Config, DEFAULTS
from app.attribute_filter import filter_by_attributes
from app.attribute_store import ExitAttributeStore
from app.exit_probe import ExitProbeCoordinator
from app.fixed_exit import (CHANGED, DYNAMIC, TRACE_SITES, UNKNOWN, ExitHistory, add_site,
                            best_per_exit, local_ipv4, local_ipv6, public_ip, public_ipv4, requires_external_exit, sample_exit)
from app.dialer import DEFAULT_BACKEND_KEYWORDS, is_backend, is_http, is_udp
from app.ippure import CHROME_HEADERS, INFO_HEADERS
from app.ippure_parser import parse_ippure_dual
from app.purity_diagnostics import InvalidScore, PurityCooldown, failure_detail
from app.purity_history import apply_history, filter_by_purity
from app.names import country_allowed, initial_country_decision, is_racknerd, resolved_country, valid_country_code
from app.score_cache import ScoreCache, normalized_ip

import httpx

from app.merge import config_id, dedup_key, expected_ip
from app.mihomo_yaml import dump_mihomo
from app.processes import start_process, stop_process, STOPPING
from app.progress import CheckTimings

try:
    from app.mmdb import lookup_mmdb_country
except ImportError:
    lookup_mmdb_country = None

log = logging.getLogger(__name__)

SELECTOR_GROUP = "MERGE-CHECK"
UDP_TYPES = ("hysteria2", "tuic", "wireguard")
INFO_TIMEOUT = 30

DELAY_URL = "https://cp.cloudflare.com/generate_204"
FALLBACK_URL = "https://www.gstatic.com/generate_204"
MAX_EXIT_LANES = 6
DEFAULT_EXIT_LANES = 4
RETEST_BATCH_SIZE = 2
MAX_FRONT_CANDIDATES = 8
RACKNERD_PROTOCOL_PRIORITY = {"tuic": 0, "anytls": 1, "hysteria2": 2, "vless": 3}

DEFAULT_CHECK_HOSTS = {"localhost": ["127.0.0.1", "::1"]}
DEFAULT_CHECK_DNS = {
    "enable": True,
    "ipv6": True,
    "use-hosts": True,
    "use-system-hosts": True,
    "default-nameserver": ["223.5.5.5", "119.29.29.29", "1.1.1.1"],
    "proxy-server-nameserver": [
        "https://dns.alidns.com/dns-query",
        "https://doh.pub/dns-query",
        "223.5.5.5",
        "1.1.1.1",
    ],
    "nameserver-policy": {"localhost,+.localhost,+.local,+.invalid": "system"},
    "proxy-server-nameserver-policy": {"localhost,+.localhost,+.local,+.invalid": "system"},
    "nameserver": ["https://dns.alidns.com/dns-query", "1.1.1.1", "8.8.8.8"],
}

_SECOND_LEVEL_PUBLIC_SUFFIXES = frozenset({"co", "com", "net", "org", "edu", "gov", "ac", "ne", "or"})


def _call_best_per_exit(cfg: Config, proxies, records, rejected, **kwargs):
    try:
        params = inspect.signature(best_per_exit).parameters
    except (TypeError, ValueError):
        params = {}
    if "dedup_mode" in params:
        kwargs["dedup_mode"] = cfg.data.get("exit_dedup_mode", "exit_protocol")
    if "max_per_exit" in params:
        kwargs["max_per_exit"] = cfg.data.get("exit_dedup_max_per_exit", 1)
    return best_per_exit(proxies, records, rejected, **kwargs)


def _affinity_key(proxy: dict) -> str:
    """Bucket key grouping nodes that share an airport/edge domain or subnet."""
    ws_opts = proxy.get("ws-opts")
    ws_host = None
    if isinstance(ws_opts, dict):
        headers = ws_opts.get("headers")
        if isinstance(headers, dict):
            ws_host = headers.get("Host") or headers.get("host")
            if not ws_host:
                for k, v in headers.items():
                    if isinstance(k, str) and k.lower() == "host" and v:
                        ws_host = v
                        break
    raw = ""
    for candidate in (ws_host, proxy.get("servername"), proxy.get("sni"), proxy.get("server")):
        if isinstance(candidate, str) and candidate.strip():
            raw = candidate.strip()
            break
    if not raw:
        return ""
    host = raw.strip("[]").rstrip(".").lower()
    if host.count(":") == 1:
        maybe_host, maybe_port = host.rsplit(":", 1)
        if maybe_port.isdigit():
            host = maybe_host
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        labels = [part for part in host.split(".") if part]
        if len(labels) >= 3 and labels[-2] in _SECOND_LEVEL_PUBLIC_SUFFIXES and len(labels[-1]) == 2:
            return ".".join(labels[-3:])
        if len(labels) >= 2:
            return ".".join(labels[-2:])
        return host
    prefix = 24 if addr.version == 4 else 48
    return str(ipaddress.ip_network((addr, prefix), strict=False))


def smart_shuffle_proxies(proxies: list[dict], batch_size: int) -> list[dict]:
    """Deterministically interleave proxies across distinct subnet/domain buckets.

    Preserves original relative order when all proxies fit in one batch or
    fall into a single affinity bucket.
    """
    if batch_size <= 0 or len(proxies) <= batch_size:
        return list(proxies)
    buckets: dict[str, deque[dict]] = {}
    for proxy in proxies:
        key = _affinity_key(proxy)
        buckets.setdefault(key, deque()).append(proxy)
    if len(buckets) <= 1:
        return list(proxies)
    queues = list(buckets.values())
    shuffled: list[dict] = []
    while queues:
        next_queues: list[deque[dict]] = []
        for q in queues:
            shuffled.append(q.popleft())
            if q:
                next_queues.append(q)
        queues = next_queues
    return shuffled


def diversify_fronts(candidates, results):
    """Keep low-delay order while spreading choices over regions and endpoints."""
    selected, regions, endpoints = [], set(), set()
    for p in candidates:
        rec = results.get(dedup_key(p), {})
        region = resolved_country(p["name"], rec) or str(p.get("server"))
        endpoint = (p.get("server"), p.get("type"))
        if region in regions or endpoint in endpoints:
            continue
        selected.append(p); regions.add(region); endpoints.add(endpoint)
        if len(selected) == MAX_FRONT_CANDIDATES:
            return selected
    for p in candidates:
        if p not in selected:
            selected.append(p)
            if len(selected) == MAX_FRONT_CANDIDATES:
                break
    return selected


def ippure_url(ip: str | None) -> str:
    return f"https://ippure.com/?ip={ip}" if ip else "https://ippure.com/"


def _worker_workdir(base: Path, worker_id: int) -> Path:
    """Per-worker mihomo home dir. Worker 0 keeps the base dir itself
    (unchanged layout, geodata already there); other workers get a
    subdirectory with symlinks to the base dir's geodata files, so
    two mihomo processes never share one home dir.

    A link that points anywhere other than this base dir (e.g. left over
    after the workdir was copied or moved) or that no longer resolves is
    replaced, so a relocated workdir repairs itself on the next round."""
    if worker_id == 0:
        return base
    d = base / f"worker-{worker_id}"
    d.mkdir(parents=True, exist_ok=True)
    for name in ("geosite.dat", "geoip.dat", "geoip.metadb", "Country.mmdb"):
        src = base / name
        dst = d / name
        target = os.path.abspath(src)
        if dst.is_symlink():
            try:
                current = os.readlink(dst)
            except OSError:
                current = None
            if current == target and src.exists():
                continue
            try:
                dst.unlink()
            except FileNotFoundError:
                pass
        elif dst.exists():
            # A real file (copy fallback); leave it alone.
            continue
        if src.exists():
            try:
                dst.symlink_to(target)
            except OSError:
                shutil.copy(src, dst)
    return d


def _shard(proxies: list[dict], workers: int) -> list[list[dict]]:
    """Round-robin split: every worker gets a mix of front and
    backend nodes (a contiguous split would put all 172 静态 nodes
    in the last shard(s), leaving other workers without a front)."""
    shards: list[list[dict]] = [[] for _ in range(workers)]
    for i, p in enumerate(proxies):
        shards[i % workers].append(p)
    return [s for s in shards if s]


def build_mihomo_config(
    proxies: list[dict],
    front_name: str | None,
    mixed_port: int,
    controller_port: int,
    extra_proxies: list[dict] | None = None,
    dns_config: dict | None = None,
    *,
    backend_keywords: tuple[str, ...] | list[str] = DEFAULT_BACKEND_KEYWORDS,
    backend_keys: set[str] | frozenset[str] | None = None,
) -> dict:
    """``extra_proxies`` (e.g. the configured check front) are added
    to the config so ``dialer-proxy`` can reference them, but are
    NOT put in the selector group and are never checked."""
    def copy_for_check(proxy):
        node = dict(proxy)
        host = str(node.get("server", ""))
        if host and "ip-version" not in node:
            try:
                ipaddress.ip_address(host.strip("[]"))
            except ValueError:
                # Prefer IPv4 A records for dual-stack domain gateways while
                # automatically falling back to IPv6 for AAAA-only domains.
                node["ip-version"] = "ipv4-prefer"
        return node

    cfg_proxies = []
    for p in proxies:
        node = copy_for_check(p)
        node.pop("dialer-proxy", None)
        # The check-only ip-version default changes the connection key.
        if is_backend(p, backend_keywords, backend_keys) and not is_udp(p):
            if not front_name:
                raise ValueError("后置 TCP 节点必须通过前置检测")
            node["dialer-proxy"] = front_name
        cfg_proxies.append(node)
    for p in (extra_proxies or []):
        if is_http(p):
            raise ValueError("HTTP 节点不能作为检测前置")
        cfg_proxies.append(copy_for_check(p))
    # NOTE: the rule MUST send traffic through the selector group.
    # An earlier version used ["MATCH,DIRECT"] here, which silently
    # routed every check straight out of the VPS: the PUT that
    # selects a node then had no effect at all, every node measured
    # the VPS egress IP (fraudScore 49 for all 323 nodes in the
    # 2026-11-12 22:20 run), and most exit IPs "mismatched". With
    # MATCH,<selector-group> the info request goes through the node
    # currently selected in MERGE-CHECK (backend TCP nodes ride the
    # front via their dialer-proxy, as set above).
    doc: dict = {
        "mixed-port": mixed_port,
        "external-controller": f"127.0.0.1:{controller_port}",
        "allow-lan": False,
        # Disabling this rejects IPv6 entry addresses even on IPv6-capable
        # hosts. Domain gateway resolution is controlled per proxy above.
        "ipv6": True,
        "unified-delay": True,
        "log-level": "warning",
        "proxies": cfg_proxies,
        "proxy-groups": [
            {"name": SELECTOR_GROUP, "type": "select",
             "proxies": [str(p["name"]) for p in proxies]},
        ],
        "rules": [f"MATCH,{SELECTOR_GROUP}"],
    }
    if isinstance(dns_config, dict) and dns_config:
        if "dns" in dns_config and isinstance(dns_config["dns"], dict):
            dns_block = copy.deepcopy(dns_config["dns"])
            hosts_block = copy.deepcopy(dns_config["hosts"]) if isinstance(dns_config.get("hosts"), dict) else (
                copy.deepcopy(DEFAULT_CHECK_HOSTS) if dns_block.get("use-hosts", True) else None
            )
        else:
            dns_block = copy.deepcopy(dns_config)
            hosts_block = copy.deepcopy(DEFAULT_CHECK_HOSTS) if dns_block.get("use-hosts", True) else None
        if hosts_block:
            doc["hosts"] = hosts_block
        doc["dns"] = dns_block
    return doc


# Security review S9: each worker's mihomo.log was append-only and grew
# forever on a long-running VPS. Truncate it at the start of a round once
# it is over MIHOMO_LOG_MAX_BYTES; the current round's output is what
# matters for diagnosis.
MIHOMO_LOG_MAX_BYTES = 5 * 1024 * 1024


def _log_mode(path: Path) -> str:
    """'w' (truncate) when the log is over the size limit, else 'a'."""
    try:
        return "w" if path.stat().st_size > MIHOMO_LOG_MAX_BYTES else "a"
    except OSError:
        return "a"


class BatchStats:
    def __init__(self):
        self.lock = threading.Lock()
        self.count = 0
        self.largest = 0
        self.errors = 0

    def record(self, size):
        with self.lock:
            self.count += 1
            self.largest = max(self.largest, size)

    def failed(self):
        with self.lock:
            self.errors += 1


class ExitLane:
    username = "worker"

    def __init__(self, checker, port):
        self.checker = checker
        self.exit_only = checker.exit_only
        self.exit_policy = checker.exit_policy
        self.exit_verification = checker.exit_verification
        self.cfg = checker.cfg
        self.info_url = checker.info_url
        self.workdir = checker.workdir
        self.custom_front_key = checker.custom_front_key
        self.port = port
        self.group = "MERGE-EXIT-" + secrets.token_hex(8)
        self.password = secrets.token_hex(16)

    @property
    def purity_cooldown(self):
        return self.checker.purity_cooldown

    @property
    def timings(self):
        return self.checker.timings

    @property
    def check_front(self):
        return self.checker.check_front

    @property
    def proc(self):
        return self.checker.proc

    def _stage_aborted(self) -> bool:
        return self.checker._stage_aborted()

    def configure(self, config):
        config["proxy-groups"].append({"name": self.group, "type": "select",
                                       "proxies": list(config["proxy-groups"][0]["proxies"])})
        config.setdefault("listeners", []).append({
            "name": self.group, "type": "socks", "listen": "127.0.0.1", "port": self.port,
            "udp": False, "proxy": self.group, "users": [{"username": self.username, "password": self.password}]})

    def check_listener(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=2) as probe:
            probe.sendall(b"\x05\x01\x02")
            with probe.makefile("rb") as stream:
                if stream.read(2) != b"\x05\x02":
                    raise RuntimeError("出口复核入口未启用身份验证")
                username = self.username.encode("ascii")
                password = self.password.encode("ascii")
                probe.sendall(bytes((1, len(username))) + username + bytes((len(password),)) + password)
                if stream.read(2) != b"\x01\x00":
                    raise RuntimeError("出口复核入口身份验证失败")

    def _select(self, name):
        self.checker._select(name, self.group)

    def _score_session(self, timeout, headers, ipv4):
        scheme = 'socks5' if ipv4 else 'socks5h'
        proxy = f"{scheme}://{self.username}:{self.password}@127.0.0.1:{self.port}"
        return self.checker._score_session(timeout, headers, ipv4, proxy=proxy)

    def _info_once(self, timeout: float = INFO_TIMEOUT, *, ipv4=False):
        return MihomoChecker._info_once(self, timeout, ipv4=ipv4)

    def _query_exit(self, provider, ipv4):
        return MihomoChecker._query_exit(self, provider, ipv4)

    def _exit_trace(self, proxy, record=None):
        return MihomoChecker._exit_trace(self, proxy, record)

    def check_one(self, proxy, attempts=2, timeout=10, exit_ip=None, *, verified_ipv6=False):
        return MihomoChecker.check_one(
            self, proxy, attempts=attempts, timeout=timeout,
            exit_ip=exit_ip, verified_ipv6=verified_ipv6,
        )


def retest_node(cfg, proxy, front=None):
    """Measure one chain with the same majority rule, isolated from scheduled workers."""
    with tempfile.TemporaryDirectory(prefix="clash-retest-") as workdir:
        with socket.socket() as mixed, socket.socket() as controller:
            mixed.bind(("127.0.0.1", 0))
            controller.bind(("127.0.0.1", 0))
            data = dict(cfg.data, connectivity_enabled=True, purity_delay_screen=False,
                        mihomo_workdir=workdir, mihomo_mixed_port=mixed.getsockname()[1],
                        mihomo_controller_port=controller.getsockname()[1])
        checker = MihomoChecker(Config(data, cfg.path))
        checker.check_front = front
        # Replay the selected chain even when the published name lost its keyword.
        checker.backend_keywords = tuple(cfg.backend_keywords)
        checker.backend_keys = {dedup_key(proxy)} if front is not None else set()
        try:
            if not checker.start([proxy]):
                raise RuntimeError("检测内核启动失败")
            delay = checker.check_connection(proxy)
            if checker.proc.poll() is not None or checker._sampling_stopped():
                raise RuntimeError("检测内核中途退出")
            samples = checker.connection_samples[proxy["name"]]
            return {"connected": delay is not None, "delay_ms": delay,
                    "targets": samples["connectivity_targets"]}
        finally:
            checker.stop()


class MihomoChecker:
    def __init__(self, config, worker_id: int = 0):
        self.cfg = config
        self.exit_only = not config.connectivity_enabled
        self.exit_policy = config.data.get('exit_policy', 'subnet')
        self.exit_verification = config.data.get('exit_verification', 'strict')
        self.exit_history = None
        self.included_countries = frozenset(config.data.get("included_countries", []))
        self.custom_front_key = None
        self.worker_id = worker_id
        self.proc: subprocess.Popen | None = None
        base_workdir = Path(config.data.get("mihomo_workdir",
                                            "/opt/clash-merge-service/mihomo"))
        self.workdir = _worker_workdir(base_workdir, worker_id)
        # Each worker owns its ports: worker i uses base+i, so N
        # mihomo instances never collide.
        self.mixed_port = int(config.data.get("mihomo_mixed_port", 7890)) + worker_id
        self.controller_port = int(config.data.get("mihomo_controller_port", 9090)) + worker_id
        self.info_url = config.data.get("purity_info_url", DEFAULTS["purity_info_url"])
        self.controller_secret = secrets.token_urlsafe(24)
        self._selector_client: httpx.Client | None = None
        self._selector_lock = threading.Lock()
        self.exit_lanes = []
        self._stage_barrier: threading.Barrier | None = None
        self.front_internal_name = "__merge_front_" + secrets.token_hex(8)
        self.purity_cooldown = PurityCooldown()
        self.score_cache: ScoreCache | None = None
        self.attr_store: ExitAttributeStore | None = None
        self.probe_coordinator: ExitProbeCoordinator | None = None
        self.prev_winners: set[str] = set()
        self.prev_front_map: dict[str, str] = {}
        self.backend_keywords = tuple(config.backend_keywords)
        self.backend_keys: set[str] = set()
        self._is_retest = False
        self.summary = {}
        self.connection_samples = {}
        self.batch_stats = BatchStats()
        self.timings = CheckTimings()
        self.batch_prefix = "MERGE-BATCH-" + secrets.token_hex(6)
        self.batch_members = {}
        self.progress = lambda **values: None
        self.finish_requested = threading.Event()
        self.cancel_requested = threading.Event()
        self._workers_lock = threading.Lock()
        self._workers = {}
        # Assigned by the backend stage; the entire chain must pass before use.
        self.check_front: dict | None = None

    def _controller(self, path: str) -> str:
        return f"http://127.0.0.1:{self.controller_port}{path}"

    def cancel(self):
        self.cancel_requested.set()
        self.finish_requested.set()
        with self._workers_lock:
            for worker in self._workers.values():
                proc = worker.proc
                if proc is not None and proc.poll() is None:
                    try:
                        proc.terminate()
                    except OSError:
                        log.warning("检测内核终止失败，等待清理", exc_info=True)

    def _stage_aborted(self) -> bool:
        return self.cancel_requested.is_set() or (self._stage_barrier is not None and self._stage_barrier.broken)

    def _sampling_stopped(self) -> bool:
        return STOPPING.is_set() or self.finish_requested.is_set() or self._stage_aborted()

    def _batches(self, proxies, start=0):
        size = self.cfg.connectivity_batch_size
        for offset in range(0, len(proxies), size):
            yield f"{self.batch_prefix}-{start + offset}", proxies[offset:offset + size]

    def _tested(self, proxies, front):
        return [proxy for proxy in proxies if front is not None or not self.cfg.skips_connectivity(proxy)]

    def start(self, proxies: list[dict]) -> bool:
        binary = shutil.which(str(self.cfg.data.get("mihomo_bin", "mihomo")))
        if not binary:
            log.warning("purity: mihomo binary not found (%s), skipping check",
                        self.cfg.data.get("mihomo_bin"))
            return False
        # Refuse occupied ports; never connect to an existing Clash instance.
        for port in (self.mixed_port, self.controller_port):
            with socket.socket() as probe:
                if os.name != "nt":
                    # A preceding test stage may leave TIME_WAIT connections.
                    # Match Go's listener reuse, while still rejecting a live listener.
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    probe.bind(("127.0.0.1", port))
                except OSError:
                    log.warning("purity worker %d: port %d is occupied", self.worker_id, port)
                    return False
        if self.check_front:
            # Renamed internally: a check front sharing its name with
            # a subscription node would make mihomo refuse the config
            # (duplicate proxy name) and lose the whole round.
            front_name: str | None = self.front_internal_name
            extra = [dict(self.check_front, name=self.front_internal_name)]
            extra[0].pop("dialer-proxy", None)
            log.info("purity worker %d: backend checks ride configured "
                     "front %s", self.worker_id,
                     self.check_front.get("name", ""))
        else:
            front_name = None
            extra = []
        dns_config = DEFAULT_CHECK_DNS if self.cfg.data.get("check_dns_enabled", True) else None
        cfg = build_mihomo_config(
            proxies, front_name, self.mixed_port,
            self.controller_port, extra_proxies=extra,
            dns_config=dns_config,
            backend_keywords=self.backend_keywords,
            backend_keys=self.backend_keys,
        )
        self.batch_members = {}
        self.exit_lanes = []
        if len(proxies) > 1 and not self._is_retest:
            raw_lanes = self.cfg.data.get("exit_lanes_per_worker", DEFAULT_EXIT_LANES)
            try:
                lane_limit = max(0, min(int(raw_lanes), MAX_EXIT_LANES))
            except (TypeError, ValueError):
                lane_limit = DEFAULT_EXIT_LANES
            target_lanes = min(lane_limit, len(proxies))
            if target_lanes > 0:
                with ExitStack() as sockets:
                    while len(self.exit_lanes) < target_lanes:
                        reserved = sockets.enter_context(socket.socket())
                        reserved.bind(("127.0.0.1", 0))
                        port = reserved.getsockname()[1]
                        if port not in (self.mixed_port, self.controller_port):
                            lane = ExitLane(self, port)
                            lane.configure(cfg)
                            self.exit_lanes.append(lane)
        if self.cfg.connectivity_enabled and self.cfg.data.get("purity_delay_screen", True):
            tested = self._tested(proxies, self.check_front)
            for group, batch in self._batches(tested):
                members = [proxy["name"] for proxy in batch]
                self.batch_members[group] = members
                cfg["proxy-groups"].append({"name": group, "type": "select", "proxies": members})
        cfg["secret"] = self.controller_secret
        self.workdir.mkdir(parents=True, exist_ok=True)
        cfg_path = self.workdir / "config.yaml"
        cfg_path.write_text(dump_mihomo(cfg), encoding="utf-8")
        if self._stage_aborted():
            return False
        # The child keeps its own copy of the fd; close ours right
        # away so every round does not leak one file handle.
        log_path = self.workdir / "mihomo.log"
        with open(log_path, _log_mode(log_path), encoding="utf-8") as logfile:
            self.proc = start_process(
                [binary, "-f", str(cfg_path), "-d", str(self.workdir)],
                stdout=logfile, stderr=subprocess.STDOUT)
        for _ in range(30):
            if self._stage_aborted():
                self.stop()
                return False
            if self.proc.poll() is not None:
                log.warning("purity worker %d: mihomo exited early (code %s), "
                            "see %s", self.worker_id, self.proc.returncode,
                            self.workdir / "mihomo.log")
                self.stop()
                return False
            try:
                r = httpx.get(self._controller("/version"), timeout=3,
                              headers={"Authorization": f"Bearer {self.controller_secret}"},
                              trust_env=False)
                if r.status_code == 200:
                    if self.exit_only or self.exit_lanes:
                        self._wait_for_exit_listeners()
                    return True
            except httpx.HTTPError:
                pass
            self.cancel_requested.wait(1)
        log.warning("purity: mihomo controller did not come up")
        self.stop()
        return False

    def _wait_for_exit_listeners(self):
        deadline = time.monotonic() + 3
        while True:
            try:
                with socket.create_connection(("127.0.0.1", self.mixed_port), timeout=2) as probe:
                    probe.sendall(b"\x05\x01\x00")
                    with probe.makefile("rb") as stream:
                        if stream.read(2) != b"\x05\x00":
                            raise RuntimeError("检测内核主入口响应异常")
                for lane in self.exit_lanes:
                    lane.check_listener()
                return
            except ConnectionRefusedError as error:
                if (self._stage_aborted() or self.proc.poll() is not None
                        or time.monotonic() >= deadline or STOPPING.wait(0.05)):
                    raise RuntimeError("出口复核入口未就绪，已停止本轮检测") from error

    def stop(self) -> None:
        try:
            if self._selector_client is not None:
                self._selector_client.close()
                self._selector_client = None
        finally:
            if self.proc is not None:
                stop_process(self.proc)
                self.proc = None

    def _select(self, name: str, group=SELECTOR_GROUP) -> None:
        with self._selector_lock:
            if self._selector_client is None:
                self._selector_client = httpx.Client(
                    headers={"Authorization": f"Bearer {self.controller_secret}"}, trust_env=False)
        response = self._selector_client.put(self._controller(f"/proxies/{group}"),
                                             json={"name": name}, timeout=10)
        response.raise_for_status()

    def _score_session(self, timeout, headers, ipv4, proxy=None):
        scheme = "socks5" if ipv4 else "http"
        return curl_requests.Session(proxy=proxy or f"{scheme}://127.0.0.1:{self.mixed_port}",
                                     curl_options={CurlOpt.IPRESOLVE: 1} if ipv4 else {},
                                     timeout=timeout, trust_env=False, allow_redirects=False,
                                     default_headers=False, headers=headers)

    def _info_once(self, timeout: float = INFO_TIMEOUT, *, ipv4=False):
        official = self.info_url == DEFAULTS["purity_info_url"]
        with self._score_session(timeout, INFO_HEADERS if official else CHROME_HEADERS,
                                 official and ipv4) as client:
            response = client.get(self.info_url)
            for _ in range(3):
                if not official or not response.is_redirect:
                    break
                target = urljoin(response.url, response.headers["location"])
                parsed = urlsplit(target)
                if parsed.scheme != "https" or parsed.netloc != urlsplit(self.info_url).netloc:
                    break
                response = client.get(target)
            return response

    def _query_exit(self, provider, ipv4):
        primary = provider == "trace"
        url = TRACE_SITES[provider]
        try:
            with self._score_session(5, CHROME_HEADERS, ipv4) as client:
                response = client.get(url)
                if response.status_code != 200:
                    return None, None, f"HTTP {response.status_code}"
                data = (dict(line.split("=", 1) for line in response.text.splitlines() if "=" in line)
                        if primary else response.json())
                if not isinstance(data, dict):
                    return None, None, "响应格式无效"
                address = normalized_ip(data.get("ip"))
                country = valid_country_code(data.get("loc" if primary else "country_code"))
                if not address:
                    return None, None, "缺少有效 IP"
                return address, country, None if country else "缺少有效地区"
        except (httpx.HTTPError, curl_requests.exceptions.RequestException, OSError) as exc:
            return None, None, type(exc).__name__
        except ValueError:
            return None, None, "响应格式无效"

    def _exit_trace(self, proxy, record=None):
        if record is None:
            record = {}
        primary = record.get("ipquery")
        if primary and primary["country"] and primary["ip"] == record.get("exit_ip"):
            record["exit_lookup"] = "ipquery"
            return primary["ip"], primary["country"]
        record["exit_lookup"] = "failed"
        try:
            self._select(str(proxy["name"]))
        except (httpx.HTTPError, ValueError, OSError) as exc:
            record["exit_error"] = f"切换节点失败 ({type(exc).__name__})"
            return None, None
        samples = {ip for row in record.get("exit_samples", []) for ip in row if ip}
        external_only = requires_external_exit(self.exit_verification, proxy, record)
        local_addresses = {local_ipv4(), local_ipv6()} if external_only else set()
        samples -= local_addresses
        ipv6 = any(':' in ip for ip in samples)
        if external_only and record.get("exit_ip"):
            ipv6 = ':' in record["exit_ip"]
        ipv4 = not ipv6 and (is_racknerd(proxy) or (
            self.cfg.data.get("purity_enabled", True) and self.info_url == DEFAULTS["purity_info_url"]))
        local = local_ipv4() if samples and not external_only else None
        if local and (samples - {local} or record.get("front_key")):
            local_addresses.add(local)
        selected = record.get("exit_ip") if external_only else None
        errors = []
        for provider, url in TRACE_SITES.items():
            address, country, error = self._query_exit(provider, ipv4)
            add_site(record.setdefault('exit_ip_sites', {}), address, url)
            if address and address in local_addresses:
                error = "返回服务器本机 IP"
            elif ipv6 and address and ':' not in address:
                error = "返回了 IPv4"
            elif external_only and not public_ip(address):
                error = error or "缺少有效公网 IP"
            elif external_only and selected and address and selected != address:
                error = "出口地址不一致"
            elif address and country:
                record["exit_lookup"] = provider
                return address, country
            elif address and not selected:
                selected = address
            errors.append(f"{'Trace' if provider == 'trace' else 'ip.sb'} {error}")
        record["exit_error"] = " / ".join(errors)
        record["exit_ip_only"] = bool(selected)
        fallback_ip = public_ip(selected or record.get("exit_ip"))
        if fallback_ip and not valid_country_code(record.get("country")):
            mmdb_cc = MihomoChecker._apply_mmdb_fallback(self, fallback_ip, record)
            if mmdb_cc:
                return fallback_ip, mmdb_cc
        return selected, None

    def _mmdb_search_dirs(self) -> tuple[Path, ...]:
        dirs: list[Path] = []
        workdir = getattr(self, "workdir", None)
        if workdir:
            dirs.append(Path(workdir))
        cfg = getattr(self, "cfg", None)
        mihomo_workdir = cfg.data.get("mihomo_workdir", "") if cfg else ""
        if mihomo_workdir:
            dirs.append(Path(mihomo_workdir))
        dirs.append(Path(__file__).resolve().parent.parent / "vendor")
        return tuple(dirs)

    def _apply_mmdb_fallback(self, address: str | None, record: dict) -> str | None:
        if lookup_mmdb_country is None or valid_country_code(record.get("country")):
            return valid_country_code(record.get("country"))
        clean_ip = public_ip(address)
        if not clean_ip:
            return None
        try:
            mmdb_cc = valid_country_code(lookup_mmdb_country(clean_ip, MihomoChecker._mmdb_search_dirs(self)))
        except Exception:
            log.debug("purity: mmdb country lookup failed for %s", clean_ip, exc_info=True)
            return None
        if mmdb_cc:
            record["country"] = mmdb_cc
            record["exit_lookup"] = "mmdb"
            record["exit_ip_only"] = False
            if record.get("exit_error"):
                record.pop("exit_error", None)
            return mmdb_cc
        return None

    def _probe_once(self, proxy, url, timeout):
        """One sample only; retries must never turn one sample into multiple votes."""
        if not self._sampling_stopped():
            try:
                r = httpx.get(self._controller("/proxies/" + quote(str(proxy["name"]), safe="") + "/delay"),
                              headers={"Authorization": f"Bearer {self.controller_secret}"},
                              params={"url": url, "timeout": timeout, "expected": "200-299"}, timeout=timeout / 1000 + 5, trust_env=False)
                r.raise_for_status()
                delay = r.json().get("delay")
                if type(delay) is int and delay > 0:
                    return delay
            except httpx.TimeoutException:
                return "检测请求超时"
            except httpx.HTTPStatusError as exc:
                return "检测请求超时" if exc.response.status_code == 504 else "内核测速失败"
            except (httpx.HTTPError, ValueError):
                return "内核请求异常"
        return None

    def check_connection(self, proxy):
        return self.connection_batch([proxy], individual=True).get(proxy["name"])

    def confirm_http_success(self, url, names):
        # Older Mihomo APIs can return a nonzero delay for an unexpected HTTP
        # status. The URL-specific health flag includes the expected-status check.
        r = httpx.get(self._controller("/proxies"),
                      headers={"Authorization": f"Bearer {self.controller_secret}"},
                      timeout=5, trust_env=False)
        r.raise_for_status()
        proxies = r.json().get("proxies", {})
        return {name for name in names
                if proxies.get(name, {}).get("extra", {}).get(url, {}).get("alive") is True}

    def connection_batch(self, proxies, individual=False, *, start=0):
        self.connection_samples = {}
        if individual or not self.cfg.data.get("purity_delay_screen", True):
            return self._sample(proxies, None)
        passed = {}
        for group, batch in self._batches(proxies, start):
            if self._sampling_stopped():
                break
            if self.batch_members and self.batch_members.get(group) != [proxy["name"] for proxy in batch]:
                raise RuntimeError("连通性检测分组与待测节点不一致，已停止本轮检测")
            self.batch_stats.record(len(batch))
            passed.update(self._sample(batch, group))
        return passed

    def _sample(self, proxies, group):
        url = str(self.cfg.data.get("connectivity_url") or DELAY_URL)
        rounds = int(self.cfg.data.get("connectivity_rounds", 3))
        passed = self._sample_target(proxies, group, url, rounds)
        if url == FALLBACK_URL or self._sampling_stopped():
            return passed
        failed = [p for p in proxies if p["name"] not in passed]
        if failed:
            self.progress(add_total=len(failed) * rounds)
            # A fixed Mihomo group would also retest the successful members.
            fallback_group = group if len(failed) == len(proxies) else None
            passed.update(self._sample_target(failed, fallback_group, FALLBACK_URL, rounds))
        return passed

    def _sample_target(self, proxies, group, url, rounds):
        timeout = int(self.cfg.data.get("connectivity_timeout_ms", 10000))
        required = rounds // 2 + 1
        samples = {p["name"]: [] for p in proxies}
        failures = {name: Counter() for name in samples}
        individual = group is None
        for index in range(rounds):
            if self._sampling_stopped():
                break
            if index and (STOPPING.wait(0.5) or self._sampling_stopped()):
                break
            results = {}
            try:
                if individual:
                    with ThreadPoolExecutor(max_workers=min(8, max(1, len(proxies)))) as pool:
                        delays = list(pool.map(lambda p: self._probe_once(p, url, timeout), proxies))
                    results = {p["name"]: d for p, d in zip(proxies, delays)}
                    valid = [name for name, delay in results.items() if type(delay) is int]
                    if valid:
                        alive = self.confirm_http_success(url, valid)
                        for name in valid:
                            if name not in alive:
                                results[name] = "HTTP 成功状态未确认"
                else:
                    results = self._batch_once(proxies, url, timeout, group)
            except (httpx.HTTPError, ValueError, TypeError) as exc:
                message = "检测请求超时" if isinstance(exc, httpx.TimeoutException) else "内核请求异常"
                results = dict.fromkeys(samples, message)
                if not individual:
                    self.batch_stats.failed()
                # This sample failed. Switch subsequent samples to individual
                # requests without giving the failed sample extra chances.
                individual = True
            for name, values in samples.items():
                result = results.get(name)
                if type(result) is int and result > 0:
                    values.append(result)
                else:
                    values.append(None)
                    failures[name][result or "未获得有效延迟"] += 1
            self.progress(units=len(proxies), samples=len(proxies),
                          phase="后置链路采样" if self.check_front else "连通性采样")
        passed = {}
        for name, values in samples.items():
            delays = [v for v in values if v is not None]
            record = self.connection_samples.setdefault(name, {"connectivity_targets": []})
            record["connectivity_targets"].append({
                "host": urlsplit(url).hostname, "attempts": len(values), "required": required,
                "successes": len(delays), "failures": dict(failures[name]),
            })
            # Existing ranking and availability fields describe one target only.
            record.update(connectivity_attempts=len(values), connectivity_successes=len(delays),
                          connectivity_required=required, connectivity_samples_ms=values)
            if len(values) == rounds and len(delays) >= required:
                passed[name] = round(statistics.median(delays))
        return passed

    def _batch_once(self, proxies, url, timeout, group):
        r = httpx.get(self._controller(f"/group/{group}/delay"),
                      headers={"Authorization": f"Bearer {self.controller_secret}"},
                      params={"url": url, "timeout": timeout, "expected": "200-299"}, timeout=timeout / 1000 + 20, trust_env=False)
        if r.status_code == 504:
            return {}  # controller explicitly reports no node passed
        r.raise_for_status()
        data = r.json()
        http_ok = self.confirm_http_success(url, [p["name"] for p in proxies])
        return {name: data[name] if name in http_ok else "HTTP 成功状态未确认"
                for name in (p["name"] for p in proxies)
                if type(data.get(name)) is int and data[name] > 0}

    def check_one(self, proxy, attempts=2, timeout=10, exit_ip=None, *, verified_ipv6=False):
        """Dual-track IPPure lookup. Missing fraudScore does NOT drop valid exit attributes."""
        empty = {
            "measured": False,
            "score": None,
            "attempts": 0,
            "attr_status": "disabled" if self.cfg.purity_attr_mode == "exit_only" else "failed",
            "is_residential": None,
            "is_broadcast": None,
            "asn": None,
            "as_organization": None,
        }
        if not self.cfg.data.get("purity_enabled", True) or self.cfg.purity_attr_mode == "exit_only":
            return {**empty, "attr_status": "disabled", "score_error": "纯净度检测已关闭"}
        failures = []
        address = exit_ip
        prefer_ipv4 = self.info_url == DEFAULTS["purity_info_url"] and not verified_ipv6
        rate_limited = False
        for attempt in range(1, attempts + 1):
            if STOPPING.is_set() or self._stage_aborted():
                break
            cooldown = self.purity_cooldown.remaining(address)
            if cooldown:
                empty["score_cooldown"] = cooldown
                break
            stage = "切换节点"
            response = None
            challenge = False
            empty["attempts"] = attempt
            try:
                with self.timings.measure("purity"):
                    self._select(str(proxy["name"]))
                    stage = "请求评分"
                    response = self._info_once(timeout, ipv4=prefer_ipv4)
                    if response.status_code == 429:
                        rate_limited = True
                    challenge = (response.headers.get("cf-mitigated", "").lower() == "challenge"
                                 or (response.status_code == 403 and
                                     "<title>just a moment..." in response.text.lower()))
                    if challenge:
                        rate_limited = True
                        raise ValueError("Cloudflare 验证页")
                    response.raise_for_status()
                    if response.status_code >= 300:
                        raise ValueError("纯净度接口重定向超限或目标不受支持")
                    stage = "解析评分响应"
                    data = response.json()
                dual = parse_ippure_dual(data, expected_ip=exit_ip, verified_ipv6=verified_ipv6)
                if dual.status == "ip_mismatch":
                    return {
                        **empty,
                        "exit_ip": exit_ip,
                        "purity_mismatch_ip": dual.observed_ip,
                        "attr_status": "ip_mismatch",
                        "attr_error_reason": dual.error_reason,
                        "purity_ip_mismatch": True,
                        "score_error": dual.error_reason,
                        "score_failures": failures,
                        "rate_limited": rate_limited,
                        "_dual_result": dual,
                    }
                if dual.status != "ok":
                    raise InvalidScore(dual.error_reason or "评分响应无效")
                self.purity_cooldown.success()
                expected = expected_ip(proxy)
                observed = dual.observed_ip
                country = dual.attributes.country_code
                result = {
                    "measured": bool(dual.purity.score_valid),
                    "score": dual.purity.score,
                    "exit_ip": observed,
                    "ip_family": dual.ip_family,
                    "country": country,
                    "attr_status": dual.attributes.status,
                    "is_residential": dual.attributes.is_residential,
                    "is_broadcast": dual.attributes.is_broadcast,
                    "asn": dual.attributes.asn,
                    "as_organization": dual.attributes.as_organization,
                    "expected_ip": expected,
                    "match": observed == expected if expected else None,
                    "ippure_url": ippure_url(observed),
                    "attempts": attempt,
                    "score_failures": failures,
                    "rate_limited": rate_limited,
                    "_dual_result": dual,
                }
                if not dual.purity.score_valid:
                    result["score_error"] = "评分接口没有返回有效分数"
                    if observed:
                        result["purity_observed_ip"] = observed
                return result
            except Exception as exc:
                failure = failure_detail(stage, exc, response, attempt, address)
                if challenge:
                    failure["reason"] = f"评分接口 · HTTP {response.status_code} Cloudflare 验证页"
                    if not failure.get("retry_after"):
                        failure["retry_after"] = "30"
                failures.append(failure)
                self.purity_cooldown.failed(address, failure)
                if challenge:
                    break
                if response is None and stage == "请求评分":
                    prefer_ipv4 = False
                elif isinstance(exc, InvalidScore) and address and ":" in address and not verified_ipv6:
                    prefer_ipv4 = self.info_url == DEFAULTS["purity_info_url"]
        return {**empty, "score_failures": failures, "rate_limited": rate_limited,
                "score_error": failures[-1]["reason"] if failures else
                empty.get("score_cooldown", {}).get("reason", "评分中止")}

    def _score_units(self):
        return int(bool(self.cfg.data.get("purity_enabled", True)) and self.cfg.purity_attr_mode != "exit_only")

    def _score_connected(self, checker, proxy, record):
        mode = self.cfg.purity_attr_mode
        enabled = bool(self.cfg.data.get("purity_enabled", True)) and mode != "exit_only"
        is_relaxed = self.exit_verification in ('relaxed', 'optional')
        external_only = requires_external_exit(self.exit_verification, proxy, record)
        ignored = {local_ipv4(), local_ipv6()} if external_only else set()
        sampled = [ip for row in record.get('exit_samples', []) for ip in row if ip and ip not in ignored]
        sampled_v6 = next((ip for ip in sampled if ':' in ip), None)
        sampled_v4 = next((ip for ip in sampled if ':' not in ip), None)
        if is_relaxed:
            sites = [ip for value in record.get('exit_ip_sites', {})
                     if (ip := public_ip(value)) and ip not in ignored]
            sampled_v4 = next((ip for ip in sites if ':' not in ip), sampled_v4)
            sampled_v6 = next((ip for ip in sites if ':' in ip), sampled_v6)
        preferred_v4 = sampled_v4 if is_relaxed or not sampled_v6 else None
        target_v6 = None if preferred_v4 else sampled_v6
        if target_v6:
            record['exit_ip'] = target_v6
        elif preferred_v4:
            record['exit_ip'] = preferred_v4
        _, advertised = initial_country_decision(proxy["name"], self.included_countries)
        needs_location = not advertised
        if needs_location and self.included_countries:
            record["requires_exit_country"] = True
        # Strict IPv4 probing can confirm an exit even when both geo services fail.
        if needs_location and not record.get("exit_ip") and len(set(sampled)) == 1:
            record["exit_ip"] = sampled[0]

        def lookup_exit():
            with self.timings.measure("exit"):
                address, location = checker._exit_trace(proxy, record)
            if address:
                record["trace_ip"] = address
            if address and self.exit_history is not None:
                general = self.exit_history.warp_general_ip(record, address)
                if general:
                    # Keep the actual Trace observation, but score and locate the sampled exit.
                    record["cf_warp_split_ip"] = address
                    record.pop("country", None)
                    return general, None
            return address, location

        if (needs_location or is_relaxed) and not enabled:
            self.progress(add_total=1, phase="查询出口地区")
            address, location = lookup_exit()
            if address and (not is_relaxed or not record.get("exit_ip") or address == record["exit_ip"]):
                record.update(exit_ip=address, country=location)
            if mode == "exit_only":
                record["attr_status"] = "disabled"
            self.progress(units=1)
        elif enabled and (self.probe_coordinator or self.score_cache or external_only):
            trace_ip, location = lookup_exit()
            if is_relaxed:
                address = preferred_v4 or target_v6 or trace_ip
            elif preferred_v4:
                address = preferred_v4 if (not trace_ip or ':' in trace_ip) else trace_ip
            elif target_v6:
                address = target_v6 if (not trace_ip or ':' not in trace_ip) else trace_ip
            else:
                address = trace_ip or target_v6 or sampled_v4
            if not address and external_only:
                record.update(attr_status="failed", score_error="未取得外部出口 IP")
                return
            if address:
                record['exit_ip'] = address
            if address and self.exit_history is not None and self._reject_before_scoring(proxy, record):
                return

            use_v6 = bool(address and ':' in address and (target_v6 or is_relaxed))

            def query_score():
                if use_v6:
                    return checker.check_one(proxy, exit_ip=address, verified_ipv6=True)
                return checker.check_one(proxy, exit_ip=address)

            if self.probe_coordinator is not None:
                record.update(self.probe_coordinator.probe_dual(
                    address, query_score, enabled=enabled, verified_ipv6=use_v6,
                ))
            elif self.score_cache:
                record.update(self.score_cache.check(address, "score", query_score, enabled=enabled))
            else:
                record.update(query_score())
            if address and not record.get("exit_ip"):
                record["exit_ip"] = address
            if trace_ip and trace_ip == record.get("exit_ip") and (record.get("exit_lookup") == "ipquery" or not record.get("country")):
                record["country"] = location
        elif enabled:
            if target_v6:
                record.update(checker.check_one(proxy, exit_ip=target_v6, verified_ipv6=True))
            elif sampled_v4:
                record.update(checker.check_one(proxy, exit_ip=sampled_v4))
            else:
                record.update(checker.check_one(proxy))
        else:
            if mode == "exit_only":
                record["attr_status"] = "disabled"
        primary = record.get("ipquery")
        if (primary and primary["ip"] == record.get("exit_ip") and not record.get("asn")
                and not record.get("as_organization") and (primary["asn"] or primary["organization"])):
            record.update(asn=primary["asn"], as_organization=primary["organization"], network_source="ipquery")
        observed = record.pop('purity_observed_ip', None)
        if record.get('purity_mismatch_ip'):
            observed = record['purity_mismatch_ip']
        elif record.get('measured'):
            observed = record.get('exit_ip')
        if observed and self.info_url == DEFAULTS['purity_info_url']:
            add_site(record.setdefault('exit_ip_sites', {}), observed, self.info_url)
        fallback_ip = public_ip(record.get("exit_ip"))
        if fallback_ip and not valid_country_code(record.get("country")):
            self._apply_mmdb_fallback(fallback_ip, record)
        if not country_allowed(resolved_country(proxy["name"], record), self.included_countries):
            record["country_rejected"] = True
            return

    def _precheck_exit(self, channel, proxy, record):
        self.progress(phase="跨站复核出口 IP")
        with self.timings.measure("exit"):
            started = time.monotonic()
            samples = sample_exit(channel, proxy)
            elapsed = time.monotonic() - started
        stats = getattr(channel, "exit_site_stats", None)
        if isinstance(stats, dict) and stats:
            record["exit_site_stats"] = stats
        sources = getattr(channel, 'exit_ip_sites', None)
        if isinstance(sources, dict) and sources:
            record['exit_ip_sites'] = sources
            if is_racknerd(proxy) and any(ip and ':' in ip for row in samples for ip in row):
                candidates = {ip for ip, sites in sources.items() if public_ipv4(ip) and len(sites) >= 2}
                if len(candidates) == 1:
                    address, country, _ = MihomoChecker._query_exit(channel, 'trace', True)
                    if address in candidates:
                        record.update(display_ipv4=address, display_country=country)
        round_obs = getattr(channel, 'exit_round_observations', None)
        if isinstance(round_obs, list) and round_obs:
            record['exit_round_observations'] = list(round_obs)
        record["exit_samples"] = samples
        ipquery = getattr(channel, "ipquery_result", None)
        if isinstance(ipquery, dict):
            record["ipquery"] = ipquery
        if record.get("exit_only"):
            record["exit_elapsed_ms"] = round(elapsed * 1000, 3)
            record["exit_successes"] = sum(bool(address) for row in samples for address in row)
        reason = self._reject_before_scoring(proxy, record)
        if len(samples) == 1 and reason == DYNAMIC:
            record["exit_early_conflict"] = True
        return reason

    def _reject_before_scoring(self, proxy, record):
        reason, _ = self.exit_history.evaluate(proxy, record)
        if reason in (DYNAMIC, CHANGED) or (record.get("exit_only") and reason == UNKNOWN
                                            and self.cfg.data.get('exit_verification', 'strict') == 'strict'):
            record["exit_precheck_rejected"] = True
            return reason
        return None

    def _check_by_exit(self, checker, shard, front):
        pending = iter(shard)
        dispatch = threading.Lock()
        scoring = threading.Lock()
        cancelled = threading.Event()
        units = 1 + self._score_units()

        def run(channel):
            records = {}
            try:
                while not cancelled.is_set() and not checker._sampling_stopped():
                    with dispatch:
                        proxy = next(pending, None)
                    if proxy is None:
                        break
                    if checker.proc.poll() is not None:
                        raise RuntimeError("检测内核在本轮中途退出")
                    record = {"exit_only": True, "connected": False, "measured": False,
                              "score": None, "attempts": 0}
                    if front is not None:
                        record["front_key"] = dedup_key(front)
                    elif self.cfg.skips_connectivity(proxy):
                        record["connectivity_skipped"] = True
                    reason = self._precheck_exit(channel, proxy, record)
                    if not reason:
                        if isinstance(channel, ExitLane):
                            if cancelled.is_set() or checker._stage_aborted() or STOPPING.is_set():
                                break
                            self._score_connected(channel, proxy, record)
                        else:
                            with scoring:
                                if cancelled.is_set() or checker._stage_aborted() or STOPPING.is_set():
                                    break
                                self._score_connected(checker, proxy, record)
                        reason, _ = self.exit_history.evaluate(proxy, record)
                    if checker.proc.poll() is not None:
                        raise RuntimeError("检测内核在本轮中途退出")
                    record["connected"] = reason is None
                    if reason:
                        record["exit_rejection"] = reason
                    records[dedup_key(proxy)] = record
                    self.progress(units=units, nodes=int(front is None or reason != UNKNOWN))
            except BaseException:
                cancelled.set()
                raise
            if STOPPING.is_set():
                raise RuntimeError("application is shutting down")
            return records

        if not checker.exit_lanes:
            return run(checker)
        with ThreadPoolExecutor(max_workers=len(checker.exit_lanes)) as pool:
            futures = [pool.submit(run, channel) for channel in checker.exit_lanes]
            return {key: record for future in as_completed(futures) for key, record in future.result().items()}

    def _check_shard(self, shard, worker_id, front=None, stage=None, *, synchronize=True, retest=False):
        cfg = self.cfg
        if retest:
            # Use individual delay requests in a fresh core, with fewer in flight.
            cfg = Config(dict(cfg.data, purity_delay_screen=False,
                              connectivity_batch_size=min(RETEST_BATCH_SIZE, cfg.connectivity_batch_size)), cfg.path)
        checker = MihomoChecker(cfg, worker_id=worker_id)
        checker._is_retest = retest
        checker.backend_keywords = self.backend_keywords
        checker.backend_keys = self.backend_keys
        checker.purity_cooldown = self.purity_cooldown
        checker.score_cache = self.score_cache
        checker.attr_store = self.attr_store
        checker.probe_coordinator = self.probe_coordinator
        checker.batch_stats = self.batch_stats
        checker.timings = self.timings
        checker.check_front = front
        checker.progress = self.progress
        checker.finish_requested = self.finish_requested
        checker.cancel_requested = self.cancel_requested
        checker._stage_barrier = stage
        results = {}
        results_lock = threading.Lock()
        prefetch = ThreadPoolExecutor(max_workers=1)
        try:
            with self._workers_lock:
                self._workers[worker_id] = checker
            if self.cancel_requested.is_set():
                raise RuntimeError("本轮检测已终止")
            if not checker.start(shard):
                raise RuntimeError(f"检测内核 worker {worker_id} 启动失败，请检查端口和内核日志")
            if stage is not None and synchronize:
                stage.wait()
                if checker.proc.poll() is not None:
                    raise RuntimeError(f"检测内核 worker {worker_id} 在等待其他分片时退出")
                stage.wait()
            if STOPPING.is_set():
                raise RuntimeError("application is shutting down")
            if self.finish_requested.is_set():
                return {}
            if self.exit_only:
                return self._check_by_exit(checker, shard, front)
            # The keyword exemption applies only to independent node checks.
            # A backend must verify the whole chain, even if its name matches.
            tested = self._tested(shard, front)
            skipped = {proxy["name"] for proxy in shard} - {proxy["name"] for proxy in tested}
            passed = {}
            sampled = 0
            batch_size = cfg.connectivity_batch_size
            score_units = self._score_units()

            def probe_batch(offset):
                batch = tested[offset:offset + batch_size]
                with self.timings.measure('connectivity'):
                    delays = checker.connection_batch(batch, start=offset) if offset else checker.connection_batch(batch)
                samples = checker.connection_samples
                return delays, dict(samples) if isinstance(samples, dict) else {}, len(batch)

            groups: list[tuple[int | None, list[dict]]] = []
            current_group: list[dict] = []
            tested_in_group = 0
            tested_offset = 0
            for p in shard:
                current_group.append(p)
                if p["name"] not in skipped:
                    tested_in_group += 1
                    if tested_in_group == batch_size:
                        groups.append((tested_offset, current_group))
                        tested_offset += tested_in_group
                        current_group = []
                        tested_in_group = 0
            if current_group:
                groups.append((tested_offset if tested_in_group else None, current_group))

            raw_lanes = getattr(checker, "exit_lanes", None)
            lanes = raw_lanes if isinstance(raw_lanes, list) and len(raw_lanes) > 0 else []
            upcoming = prefetch.submit(probe_batch, 0) if tested else None
            samples = {}

            for batch_offset, group in groups:
                if STOPPING.is_set():
                    raise RuntimeError("application is shutting down")
                if self.finish_requested.is_set() or (stage is not None and stage.broken):
                    break
                if checker.proc.poll() is not None:
                    raise RuntimeError("检测内核在本轮中途退出")
                if batch_offset is not None:
                    delays, samples, size = upcoming.result()
                    passed.update(delays)
                    sampled += size
                    if self.finish_requested.is_set() or (stage is not None and stage.broken):
                        break
                    if STOPPING.is_set():
                        raise RuntimeError("application is shutting down")
                    if sampled < len(tested):
                        upcoming = prefetch.submit(probe_batch, sampled)

                prepared = []
                verify_items = []
                for p in group:
                    skip = p["name"] in skipped
                    connected = skip or p["name"] in passed
                    rec = {"connected": connected, "delay_ms": passed.get(p["name"]),
                           "measured": False, "score": None, "attempts": 0}
                    if skip:
                        rec["connectivity_skipped"] = True
                    else:
                        rec.update(samples.get(p["name"], {}))
                    if front is not None:
                        rec["front_key"] = dedup_key(front)
                    needs_verify = False
                    if connected and self.exit_history is not None and self.exit_history.known_dynamic(p):
                        rec["exit_history_skipped"] = True
                    elif connected:
                        needs_verify = True
                    else:
                        rec["connectivity_error"] = (
                            f"连通性 {rec.get('connectivity_successes', 0)}/{rec.get('connectivity_attempts', 0)} 次通过，未达到严格多数"
                        )
                    prepared.append((p, rec, needs_verify))
                    if needs_verify:
                        verify_items.append((p, rec))

                if len(verify_items) >= 2 and lanes:
                    for p, rec, needs_verify in prepared:
                        if needs_verify:
                            continue
                        if STOPPING.is_set():
                            raise RuntimeError("application is shutting down")
                        if self.finish_requested.is_set() or (stage is not None and stage.broken):
                            break
                        if checker.proc.poll() is not None:
                            raise RuntimeError("检测内核在本轮中途退出")
                        results[dedup_key(p)] = rec
                        complete = rec["connected"] or (front is None and (retest or not self._needs_retest(rec)))
                        self.progress(units=score_units, nodes=int(complete), phase=None)

                    if self.finish_requested.is_set() or (stage is not None and stage.broken):
                        break

                    lane_queue: queue.Queue = queue.Queue()
                    for lane in lanes:
                        lane_queue.put(lane)
                    batch_cancelled = threading.Event()

                    def verify_one(item):
                        proxy, rec = item
                        if (batch_cancelled.is_set() or self.finish_requested.is_set()
                                or (stage is not None and stage.broken)):
                            return
                        if STOPPING.is_set():
                            raise RuntimeError("application is shutting down")
                        if checker.proc.poll() is not None:
                            raise RuntimeError("检测内核在本轮中途退出")
                        lane = lane_queue.get()
                        try:
                            if (batch_cancelled.is_set() or self.finish_requested.is_set()
                                    or (stage is not None and stage.broken)):
                                return
                            if self.exit_history is None or not self._precheck_exit(lane, proxy, rec):
                                if (not self.cancel_requested.is_set() and not batch_cancelled.is_set()
                                        and (stage is None or not stage.broken)):
                                    self._score_connected(lane, proxy, rec)
                            if checker.proc.poll() is not None:
                                raise RuntimeError("检测内核在本轮中途退出")
                        finally:
                            lane_queue.put(lane)
                        with results_lock:
                            results[dedup_key(proxy)] = rec
                        self.progress(
                            units=score_units,
                            nodes=1,
                            phase="节点评分" if score_units and not rec.get("exit_precheck_rejected") else None,
                        )

                    with ThreadPoolExecutor(max_workers=len(lanes)) as lane_pool:
                        futures = [lane_pool.submit(verify_one, item) for item in verify_items]
                        try:
                            for future in as_completed(futures):
                                future.result()
                        except BaseException:
                            batch_cancelled.set()
                            for future in futures:
                                future.cancel()
                            raise
                else:
                    for p, rec, needs_verify in prepared:
                        if STOPPING.is_set():
                            raise RuntimeError("application is shutting down")
                        if self.finish_requested.is_set() or (stage is not None and stage.broken):
                            break
                        if checker.proc.poll() is not None:
                            raise RuntimeError("检测内核在本轮中途退出")
                        if needs_verify:
                            if self.exit_history is None or not self._precheck_exit(checker, p, rec):
                                if not self.cancel_requested.is_set() and (stage is None or not stage.broken):
                                    self._score_connected(checker, p, rec)
                        results[dedup_key(p)] = rec
                        # A failed direct node only finishes after its final sample round.
                        complete = rec["connected"] or (front is None and (retest or not self._needs_retest(rec)))
                        self.progress(units=score_units, nodes=int(complete),
                                      phase="节点评分" if score_units and rec["connected"] and not rec.get("exit_precheck_rejected") else None)
            log.info("worker %d: connectivity passed %d/%d, skipped %d; front=%s", worker_id,
                     len(passed), sampled, len(skipped), front.get("name") if front else "direct")
            log.info("worker %d: scoring complete, measured %d/%d", worker_id,
                     sum(bool(rec.get("measured")) for rec in results.values()), len(passed))
            return results
        finally:
            prefetch.shutdown(wait=True, cancel_futures=True)
            with self._workers_lock:
                self._workers.pop(worker_id, None)
            checker.stop()

    def _run_stage(self, proxies, front=None, *, retest=False):
        if not proxies:
            return {}
        workers = max(1, min(self.cfg.purity_workers, len(proxies)))
        if workers == 1:
            return self._check_shard(proxies, 0, front, retest=retest)
        stage = threading.Barrier(workers)
        results = {}
        with ThreadPoolExecutor(max_workers=workers) as pool:
            try:
                futures = [pool.submit(self._check_shard, shard, worker_id, front, stage, retest=retest)
                           for worker_id, shard in enumerate(_shard(proxies, workers))]
                for future in as_completed(futures):
                    results.update(future.result())
            except BaseException:
                stage.abort()
                raise
        return results

    def _needs_retest(self, record):
        return (not self.exit_only and self.cfg.data.get("purity_delay_screen", True)
                and not record.get("connected") and bool(record.get("connectivity_targets")))

    def _retest_failed(self, proxies, results, units, front=None):
        """Retry once after the batch workers have stopped. Each target votes independently."""
        failed = {}
        for proxy in proxies:
            key = dedup_key(proxy)
            if self._needs_retest(results.get(key, {})):
                failed[key] = proxy
        if not failed:
            return 0
        # Unfinished retries follow the usual early-finish path, like pending backend checks.
        initial = {key: results.pop(key)["connectivity_targets"] for key in failed}
        if self._sampling_stopped():
            return 0
        self.progress(add_total=len(failed) * units, phase="淘汰前自动复测")
        checked = self._run_stage(list(failed.values()), front, retest=True)
        for key, record in checked.items():
            targets = record["connectivity_targets"]
            for target in targets:
                target["retest"] = True
            record["connectivity_targets"] = initial[key] + targets
        results.update(checked)
        recovered = sum(record["connected"] for record in checked.values())
        log.info("connectivity retest: passed %d/%d, chained=%s", recovered, len(checked), front is not None)
        return len(checked)

    def _check_backends(self, backends, candidates, units):
        raw_early_stop = self.cfg.data.get("backend_dead_early_stop", 4)
        try:
            early_stop_limit = max(0, int(raw_early_stop)) if raw_early_stop is not None else 4
        except (TypeError, ValueError):
            early_stop_limit = 4
        early_stop_active = early_stop_limit > 0 and len(candidates) >= 5

        def _is_zero_response(record: dict) -> bool:
            if record.get("connected"):
                return False
            if int(record.get("connectivity_successes") or 0) > 0:
                return False
            if any(int(target.get("successes") or 0) > 0
                   for target in record.get("connectivity_targets") or []):
                return False
            if int(record.get("exit_successes") or 0) > 0:
                return False
            if record.get("exit_ip") or record.get("observed_ips"):
                return False
            samples = record.get("exit_samples") or []
            if any(ip for row in samples for ip in row):
                return False
            return True

        zero_lock = threading.Lock()
        zero_streak: dict[str, int] = {}
        zero_servers: dict[str, set[str]] = {}
        tried_fronts_by_node: dict[str, set[str]] = {}
        attempted_once: set[str] = set()

        def _update_retry_list(tested_nodes, checked, front):
            front_cid = config_id(front)
            front_server = str(front.get("server", "")).strip().lower()
            retry = []
            stopped_count = 0
            for proxy in tested_nodes:
                pkey = dedup_key(proxy)
                record = checked.get(pkey, {})
                with zero_lock:
                    tried_fronts_by_node.setdefault(pkey, set()).add(front_cid)
                if record.get("connected") or record.get("exit_rejection") in (DYNAMIC, CHANGED):
                    continue
                if early_stop_active:
                    with zero_lock:
                        if _is_zero_response(record):
                            zero_streak[pkey] = zero_streak.get(pkey, 0) + 1
                            if front_server:
                                zero_servers.setdefault(pkey, set()).add(front_server)
                            if (zero_streak[pkey] >= early_stop_limit
                                    and len(zero_servers.get(pkey, ())) >= 2):
                                record["backend_dead_early_stop"] = True
                                stopped_count += 1
                                continue
                        else:
                            zero_streak[pkey] = 0
                            zero_servers.pop(pkey, None)
                retry.append(proxy)
            if stopped_count:
                self.progress(nodes=stopped_count)
            return retry

        records = {}
        attempts = 0
        tried = 0
        remaining_backends = list(backends)

        # Sticky Front fast-path: verify backends that succeeded on a still-eligible
        # front in the previous run before walking the general candidate list.
        prev_map = self.prev_front_map if isinstance(self.prev_front_map, dict) else {}
        if prev_map and backends and candidates:
            front_by_cid = {config_id(front): front for front in candidates}
            sticky_groups: dict[str, list[dict]] = {}
            sticky_keys: set[str] = set()
            for proxy in backends:
                fcid = prev_map.get(config_id(proxy))
                if fcid and fcid in front_by_cid:
                    sticky_groups.setdefault(fcid, []).append(proxy)
                    sticky_keys.add(dedup_key(proxy))
            if sticky_groups:
                failed_sticky: set[str] = set()
                for fcid, group in sticky_groups.items():
                    if self.finish_requested.is_set():
                        break
                    if STOPPING.is_set():
                        raise RuntimeError("application is shutting down")
                    front = front_by_cid[fcid]
                    self.progress(phase="检测后置节点链路")
                    checked = self._run_stage(group, front)
                    records.update(checked)
                    attempts += len(checked)
                    tried += 1
                    for proxy in group:
                        attempted_once.add(dedup_key(proxy))
                    for proxy in _update_retry_list(group, checked, front):
                        failed_sticky.add(dedup_key(proxy))
                remaining_backends = [
                    proxy for proxy in backends
                    if dedup_key(proxy) not in sticky_keys or dedup_key(proxy) in failed_sticky
                ]
                if not remaining_backends or self.finish_requested.is_set():
                    return records, remaining_backends, attempts, tried

        def attempt(pending, fronts, worker_id=None, stage=None):
            local_records = {}
            local_attempts = local_tried = 0
            for index, front in enumerate(fronts):
                joining_stage = stage is not None and index == 0
                if not pending or (stage is not None and stage.broken):
                    break
                if self.finish_requested.is_set() and not joining_stage:
                    break
                if STOPPING.is_set():
                    raise RuntimeError("application is shutting down")
                front_cid = config_id(front)
                with zero_lock:
                    to_test = [p for p in pending if front_cid not in tried_fronts_by_node.get(dedup_key(p), ())]
                    already_skipped = [p for p in pending if front_cid in tried_fronts_by_node.get(dedup_key(p), ())]
                if not to_test:
                    if joining_stage and stage is not None:
                        stage.wait()
                        stage.wait()
                    continue
                with zero_lock:
                    extra_nodes = sum(dedup_key(p) in attempted_once for p in to_test)
                    for p in to_test:
                        attempted_once.add(dedup_key(p))
                self.progress(add_total=extra_nodes * units if extra_nodes else 0,
                              phase="检测后置节点链路")
                if worker_id is None:
                    checked = self._run_stage(to_test, front)
                else:
                    checked = self._check_shard(to_test, worker_id, front, stage, synchronize=joining_stage)
                local_records.update(checked)
                local_attempts += len(checked)
                local_tried += 1
                retry_tested = _update_retry_list(to_test, checked, front)
                if already_skipped:
                    retry_keys = {dedup_key(p) for p in retry_tested} | {dedup_key(p) for p in already_skipped}
                    pending = [p for p in pending if dedup_key(p) in retry_keys]
                else:
                    pending = retry_tested
            return local_records, pending, local_attempts, local_tried

        if len(candidates) < 3 or min(len(remaining_backends), self.cfg.purity_workers) < 2:
            r, pending, a, t = attempt(remaining_backends, candidates)
            records.update(r)
            return records, pending, attempts + a, tried + t
        r, pending, a, t = attempt(remaining_backends, candidates[:1])
        records.update(r)
        attempts += a
        tried += t
        if not pending or self.finish_requested.is_set():
            return records, pending, attempts, tried
        workers = min(len(pending), self.cfg.purity_workers)
        stage = threading.Barrier(workers)
        remaining = []
        max_depth = 0
        with ThreadPoolExecutor(max_workers=workers) as pool:
            try:
                futures = [pool.submit(attempt, shard, candidates[1:], worker_id, stage)
                           for worker_id, shard in enumerate(_shard(pending, workers))]
                for future in as_completed(futures):
                    checked, failed, count, depth = future.result()
                    records.update(checked)
                    remaining.extend(failed)
                    attempts += count
                    max_depth = max(max_depth, depth)
            except BaseException:
                stage.abort()
                raise
        return records, remaining, attempts, tried + max_depth

    def check_all(self, proxies):
        self.summary = {}
        self.timings = CheckTimings()
        self.batch_stats = BatchStats()
        if self.exit_only and self.exit_history is None:
            self.exit_history = ExitHistory(self.cfg)
        batch_size = self.cfg.connectivity_batch_size
        self.score_cache = ScoreCache(self.cfg.path.parent)
        self.attr_store = ExitAttributeStore(self.cfg.path.parent)
        self.probe_coordinator = ExitProbeCoordinator(
            self.score_cache,
            self.attr_store,
            ttl_hours=self.cfg.data.get("attribute_ttl_hours", 24),
            cooldown=self.purity_cooldown,
        )
        try:
            return self._check_all(proxies)
        finally:
            self.summary["check_timings"] = self.timings.snapshot()
            self.summary.update({"connectivity_enabled": not self.exit_only,
                                 "purity_delay_screen": not self.exit_only and self.cfg.data.get("purity_delay_screen", True),
                                 "connectivity_batch_size": batch_size,
                                 "connectivity_batches": self.batch_stats.count,
                                 "connectivity_batch_max": self.batch_stats.largest,
                                 "connectivity_batch_errors": self.batch_stats.errors})
            if self.probe_coordinator is not None:
                self.summary.update(self.probe_coordinator.metrics())
            self.summary["score_cache_failed"] = self.score_cache.failed
            self.probe_coordinator = None
            if self.attr_store is not None:
                self.attr_store.close()
                self.attr_store = None
            self.score_cache.close()
            self.score_cache = None

    def _front_allowed(self, proxy, country):
        scope = self.cfg.data.get("front_scope", "all")
        if scope == "country":
            return country in self.cfg.data.get("front_countries", [])
        if scope == "keyword":
            source = self.cfg.check_front if dedup_key(proxy) == self.custom_front_key else proxy
            name = source["name"].casefold()
            return any(word.strip() and word.strip().casefold() in name
                       for word in self.cfg.data.get("front_keywords", []))
        return scope == "all"

    def _check_all(self, proxies):
        score_units = self._score_units()
        rounds = 0 if self.exit_only else int(self.cfg.data.get("connectivity_rounds", 3))
        units = (rounds or 1) + score_units
        direct, backends, excluded = [], [], []
        results = {}
        for proxy in proxies:
            if self.exit_history is not None and self.exit_history.known_dynamic(proxy):
                excluded.append(proxy)
                results[dedup_key(proxy)] = {"connected": False, "exit_history_skipped": True,
                                             "exit_rejection": CHANGED, "measured": False, "score": None}
            elif is_backend(proxy, self.backend_keywords, self.backend_keys) and not is_udp(proxy):
                backends.append(proxy)
            else:
                direct.append(proxy)
        self.progress(total=sum(score_units if rounds and self.cfg.skips_connectivity(proxy) else units
                                for proxy in direct) + len(backends) * units,
                      total_nodes=len(proxies), nodes=len(excluded), phase="检测普通节点")
        if direct:
            direct_ordered = (
                smart_shuffle_proxies(direct, self.cfg.connectivity_batch_size)
                if self.cfg.data.get("shuffle_test_order", True) else direct
            )
            with self.timings.measure("direct"):
                results.update(self._run_stage(direct_ordered))
                self._retest_failed(direct_ordered, results, units)
        if self.cancel_requested.is_set():
            return {}
        if self.exit_history is not None and (direct or excluded):
            self.exit_history.verify(direct + excluded, results)
        direct_samples = [record["connectivity_samples_ms"] for record in results.values()
                          if record.get("connectivity_samples_ms")]
        # RackNerd is preferred even when exempt from independent sampling:
        # its availability as a front is established by the full backend chain.
        # Other fallback fronts must have actually passed this round's probes.
        candidates = []
        for proxy in direct:
            record = results.get(dedup_key(proxy), {})
            if is_backend(proxy, self.backend_keywords, self.backend_keys) or not record.get("connected"):
                continue
            if self.exit_history is not None and not (
                    record.get('fixed_exit') or record.get('dynamic_exit_passed') or record.get('exit_unverified')):
                continue
            country = resolved_country(proxy["name"], record)
            if not country_allowed(country, self.included_countries) or not self._front_allowed(proxy, country):
                continue
            if is_racknerd(proxy) or not record.get("connectivity_skipped"):
                candidates.append(proxy)
        eligible = candidates
        if backends and candidates:
            scored = results
            if self.cfg.data.get("purity_filter_enabled", False) and self.cfg.purity_attr_mode != "exit_only":
                scored = apply_history(self.cfg, candidates, results)
                eligible, _ = filter_by_purity(self.cfg, eligible, scored)
            if self.cfg.purity_attr_mode == "dual_track" and self.cfg.data.get("attribute_filter_enabled", False):
                eligible, _ = filter_by_attributes(self.cfg, eligible, scored)
        eligible_keys = {dedup_key(p) for p in eligible}
        if self.exit_history is not None and self.cfg.data.get('exit_dedup_enabled', True):
            candidates = [proxy for proxy in eligible if is_racknerd(proxy)]
            candidates.extend(_call_best_per_exit(
                self.cfg,
                [proxy for proxy in eligible if not is_racknerd(proxy)],
                results, [], prev_winners=self.prev_winners,
            ))
        elif self.exit_history is not None:
            candidates = eligible

        def quality(p):
            record = results[dedup_key(p)]
            if self.exit_only:
                return (dedup_key(p) not in eligible_keys, -record.get("exit_successes", 0),
                        record.get("exit_elapsed_ms", float("inf")))
            return (dedup_key(p) not in eligible_keys, record.get("delay_ms") or float("inf"))

        preferred = [p for p in candidates if is_racknerd(p)]
        preferred.sort(key=lambda p: (RACKNERD_PROTOCOL_PRIORITY.get(
            str(p.get("type", "")).lower(), len(RACKNERD_PROTOCOL_PRIORITY)), *quality(p)))
        fallback = sorted((p for p in candidates if not is_racknerd(p)), key=quality)
        # Do not diversify or cap RackNerd: even protocols on the same host
        # must be exhausted in priority order before using an ordinary front.
        candidates = preferred + diversify_fronts(fallback, results)
        # A filtered-out front would also remove every backend pinned to it.
        # Preserve the priority order among publishable fronts first; only
        # test the remaining ones if those chains all fail (or none qualify).
        candidates.sort(key=lambda p: dedup_key(p) not in eligible_keys)
        self.summary = {"front_candidates": [p["name"] for p in candidates],
                        "connectivity_direct_sampled": len(direct_samples),
                        "connectivity_direct_successes": [sum(value is not None for value in values)
                                                         for values in zip(*direct_samples)],
                        "connectivity_rounds": rounds,
                        "connectivity_url": self.cfg.data.get("connectivity_url") or DELAY_URL,
                        "connectivity_timeout_ms": self.cfg.data.get("connectivity_timeout_ms", 10000)}
        pending, attempts, fronts_tried = backends, 0, 0
        if backends and candidates and not self.finish_requested.is_set():
            with self.timings.measure("chain"):
                checked, pending, attempts, fronts_tried = self._check_backends(backends, candidates, units)
                # Only retry after exhausting front failover, on the last tested chain.
                attempts += self._retest_failed(pending, checked, units, candidates[-1])
                pending = [p for p in pending if not checked.get(dedup_key(p), {}).get("connected")]
            results.update(checked)
        self.summary.update(
            backend_attempts=attempts,
            backend_fronts_tried=fronts_tried,
            backend_dead_early_stopped=sum(bool(r.get("backend_dead_early_stop")) for r in results.values()),
        )
        if self.cancel_requested.is_set():
            return {}
        if self.exit_history is not None:
            self.exit_history.verify(backends, results)
        if self.finish_requested.is_set():
            for proxy in pending:
                results.pop(dedup_key(proxy), None)
            backends = []
        else:
            self.progress(nodes=len(pending), units=0 if fronts_tried else units * len(pending))
        for p in backends:
            results.setdefault(dedup_key(p), {"connected": False, "connectivity_attempts": 0,
                               "connectivity_error": "本轮没有测通的前置节点，无法验证后置链路",
                               "measured": False, "score": None, "attempts": 0})
        retested = [record for record in results.values()
                    if any(target.get("retest") for target in record.get("connectivity_targets", []))]
        self.summary.update(connectivity_retested=len(retested),
                            connectivity_recovered=sum(record["connected"] for record in retested))
        self.summary["purity_backfilled"] = self._backfill_purity(results)
        self.summary['exit_history_skipped'] = sum(bool(record.get('exit_history_skipped')) for record in results.values())
        self.summary['exit_early_conflicts'] = sum(bool(record.get('exit_early_conflict')) for record in results.values())
        self.summary['exit_precheck_rejected'] = sum(bool(record.get('exit_precheck_rejected')) for record in results.values())
        lookups = Counter(rec["exit_lookup"] for rec in results.values() if "exit_lookup" in rec)
        errors = [{"name": proxy["name"], "reason": rec["exit_error"], "ip_only": bool(rec.get("exit_ip_only"))}
                  for proxy in proxies if (rec := results.get(dedup_key(proxy), {})).get("exit_error")]
        ip_only = sum(item["ip_only"] for item in errors)
        self.summary.update({
            "exit_lookup_total": sum(lookups.values()),
            "exit_ipquery_success": lookups["ipquery"],
            "exit_trace_success": lookups["trace"],
            "exit_ipsb_success": lookups["ipsb"],
            "exit_mmdb_success": lookups["mmdb"],
            "exit_lookup_failed": lookups["failed"],
            "exit_missing_ip": lookups["failed"] - ip_only,
            "exit_missing_country": ip_only,
            "exit_errors": errors,
        })
        return results

    def _backfill_purity(self, results):
        if not self.score_cache or not self.cfg.data.get("purity_enabled", True):
            return 0
        count = 0
        for record in results.values():
            if record.get("purity_ip_mismatch") or record.get("exit_unverified"):
                continue
            if not record.get("connected") or not record.get("exit_ip") or record.get("country_rejected"):
                continue
            if record.get("score") is not None and record.get("score_source") != "history":
                continue
            cached = self.score_cache.check(record["exit_ip"], "score")
            if cached.get("score_source") == "daily":
                record.update(score=cached["score"], score_source="daily", measured=False)
                count += 1
        return count
