"""Mandatory current-round connectivity; scoring is independent and optional.

TCP backend nodes use a front verified during this round. Output pins that
exact front, so client selection cannot silently change the tested chain.
"""
from __future__ import annotations

import logging
import ipaddress
import re
import os
import shutil
import subprocess
import time
import secrets
import socket
import statistics
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote
from app.dialer import is_backend, is_udp
from app.ig import IGRiskClient
from app.ippure import CloudflareIPMismatch, CloudflareRiskClient
from app.purity_history import apply_history, filter_by_purity
from app.names import CC_TO_CN

import httpx
import yaml

from app.merge import dedup_key, expected_ip
from app.processes import start_process, stop_process, STOPPING

log = logging.getLogger(__name__)

SELECTOR_GROUP = "MERGE-CHECK"
UDP_TYPES = ("hysteria2", "tuic", "wireguard")
INFO_TIMEOUT = 30

# Each node must pass a strict majority of all configured samples.
DELAY_URL = "https://cp.cloudflare.com/generate_204"
MAX_FRONT_CANDIDATES = 8
RACKNERD_PROTOCOL_PRIORITY = {"tuic": 0, "anytls": 1, "hysteria2": 2, "vless": 3}


def is_racknerd(proxy):
    return "racknerd" in str(proxy.get("name", "")).casefold()


def diversify_fronts(candidates, results):
    """Keep low-delay order while spreading choices over regions and endpoints."""
    selected, regions, endpoints = [], set(), set()
    for p in candidates:
        rec = results.get(dedup_key(p), {})
        flag = re.search(r"[\U0001f1e6-\U0001f1ff]{2}", p["name"])
        region = rec.get("country") or next((cc for cc, cn in CC_TO_CN.items() if cn in p["name"]), None)
        region = region or (flag.group() if flag else str(p.get("server")))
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


def build_mihomo_config(proxies: list[dict], front_name: str | None,
                         mixed_port: int, controller_port: int,
                         extra_proxies: list[dict] | None = None) -> dict:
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
                # Preserve IPv4 resolution for domain-based gateways without
                # blocking proxies whose entry address is an IPv6 literal.
                node["ip-version"] = "ipv4"
        return node

    cfg_proxies = []
    for p in proxies:
        node = copy_for_check(p)
        # Never inherit a dialer-proxy from the source: by default
        # every node (backend included) is checked direct.
        node.pop("dialer-proxy", None)
        # Only with an explicitly enabled check front do backend TCP
        # nodes ride it; UDP nodes cannot carry dialer-proxy.
        if front_name and "静态" in str(node.get("name", "")):
            if not is_udp(node):
                node["dialer-proxy"] = front_name
        cfg_proxies.append(node)
    for p in (extra_proxies or []):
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
    return {
        "mixed-port": mixed_port,
        "external-controller": f"127.0.0.1:{controller_port}",
        "allow-lan": False,
        # Disabling this rejects IPv6 entry addresses even on IPv6-capable
        # hosts. Domain gateway resolution is controlled per proxy above.
        "ipv6": True,
        "log-level": "warning",
        "proxies": cfg_proxies,
        "proxy-groups": [
            {"name": SELECTOR_GROUP, "type": "select",
             "proxies": [str(p["name"]) for p in proxies]},
        ],
        "rules": [f"MATCH,{SELECTOR_GROUP}"],
    }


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


class MihomoChecker:
    def __init__(self, config, worker_id: int = 0):
        self.cfg = config
        self.worker_id = worker_id
        self.proc: subprocess.Popen | None = None
        base_workdir = Path(config.data.get("mihomo_workdir",
                                            "/opt/clash-merge-service/mihomo"))
        self.workdir = _worker_workdir(base_workdir, worker_id)
        # Each worker owns its ports: worker i uses base+i, so N
        # mihomo instances never collide.
        self.mixed_port = int(config.data.get("mihomo_mixed_port", 7890)) + worker_id
        self.controller_port = int(config.data.get("mihomo_controller_port", 9090)) + worker_id
        self.info_url = config.data.get("purity_info_url",
                                        "https://my.123169.xyz/v1/info")
        self.controller_secret = secrets.token_urlsafe(24)
        self.front_internal_name = "__merge_front_" + secrets.token_hex(8)
        self.score_failures = 0
        self.cf_failures = 0
        self.cf_client = None
        self.ig_failures = 0
        self.ig_client = IGRiskClient()
        self.summary = {}
        self.connection_samples = {}
        self.progress = lambda **values: None
        # Assigned by the backend stage; the entire chain must pass before use.
        self.check_front: dict | None = None

    def _controller(self, path: str) -> str:
        return f"http://127.0.0.1:{self.controller_port}{path}"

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
        cfg = build_mihomo_config(proxies, front_name, self.mixed_port,
                                  self.controller_port, extra_proxies=extra)
        cfg["secret"] = self.controller_secret
        self.workdir.mkdir(parents=True, exist_ok=True)
        cfg_path = self.workdir / "config.yaml"
        cfg_path.write_text(yaml.safe_dump(cfg, allow_unicode=True,
                                           sort_keys=False), encoding="utf-8")
        # The child keeps its own copy of the fd; close ours right
        # away so every round does not leak one file handle.
        log_path = self.workdir / "mihomo.log"
        with open(log_path, _log_mode(log_path), encoding="utf-8") as logfile:
            self.proc = start_process(
                [binary, "-f", str(cfg_path), "-d", str(self.workdir)],
                stdout=logfile, stderr=subprocess.STDOUT)
        for _ in range(30):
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
                    return True
            except httpx.HTTPError:
                pass
            time.sleep(1)
        log.warning("purity: mihomo controller did not come up")
        self.stop()
        return False

    def stop(self) -> None:
        if self.proc is not None:
            stop_process(self.proc)
            self.proc = None

    def _select(self, name: str) -> None:
        r = httpx.put(self._controller(f"/proxies/{SELECTOR_GROUP}"),
                      headers={"Authorization": f"Bearer {self.controller_secret}"},
                      json={"name": name}, timeout=10, trust_env=False)
        r.raise_for_status()

    def _info_once(self, timeout: float = INFO_TIMEOUT) -> dict:
        proxy = f"http://127.0.0.1:{self.mixed_port}"
        with httpx.Client(proxy=proxy, timeout=timeout,
                          trust_env=False) as client:
            r = client.get(self.info_url,
                           headers={"User-Agent": "Mozilla/5.0"})
            r.raise_for_status()
            return r.json()


    def _probe_once(self, proxy):
        """One sample only; retries must never turn one sample into multiple votes."""
        url = str(self.cfg.data.get("connectivity_url") or DELAY_URL)
        timeout = int(self.cfg.data.get("connectivity_timeout_ms", 10000))
        if not STOPPING.is_set():
            try:
                r = httpx.get(self._controller("/proxies/" + quote(str(proxy["name"]), safe="") + "/delay"),
                              headers={"Authorization": f"Bearer {self.controller_secret}"},
                              params={"url": url, "timeout": timeout, "expected": "200-299"}, timeout=timeout / 1000 + 5, trust_env=False)
                r.raise_for_status()
                delay = r.json().get("delay")
                if type(delay) is int and delay > 0 and proxy["name"] in self.confirm_http_success(url, [proxy["name"]]):
                    return delay
            except (httpx.HTTPError, ValueError):
                pass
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

    def connection_batch(self, proxies, individual=False):
        url = str(self.cfg.data.get("connectivity_url") or DELAY_URL)
        timeout = int(self.cfg.data.get("connectivity_timeout_ms", 10000))
        rounds = int(self.cfg.data.get("connectivity_rounds", 3))
        required = rounds // 2 + 1
        samples = {p["name"]: [] for p in proxies}
        individual = individual or not self.cfg.data.get("purity_delay_screen", True)
        for index in range(rounds):
            if STOPPING.is_set():
                break
            if index and STOPPING.wait(0.5):
                break
            passed = {}
            try:
                if individual:
                    with ThreadPoolExecutor(max_workers=min(8, max(1, len(proxies)))) as pool:
                        delays = list(pool.map(self._probe_once, proxies))
                    passed = {p["name"]: d for p, d in zip(proxies, delays) if d is not None}
                else:
                    passed = self._batch_once(proxies, url, timeout)
            except (httpx.HTTPError, ValueError, TypeError):
                # This sample failed. Switch subsequent samples to individual
                # requests without giving the failed sample extra chances.
                individual = True
            for p in proxies:
                samples[p["name"]].append(passed.get(p["name"]))
            self.progress(units=len(proxies), phase="连通性采样")
        self.connection_samples = {
            name: {"connectivity_attempts": len(values),
                   "connectivity_successes": sum(v is not None for v in values),
                   "connectivity_required": required, "connectivity_samples_ms": values}
            for name, values in samples.items()}
        return {name: round(statistics.median([v for v in values if v is not None]))
                for name, values in samples.items()
                if len(values) == rounds and sum(v is not None for v in values) >= required}

    def _batch_once(self, proxies, url, timeout):
        r = httpx.get(self._controller(f"/group/{SELECTOR_GROUP}/delay"),
                      headers={"Authorization": f"Bearer {self.controller_secret}"},
                      params={"url": url, "timeout": timeout, "expected": "200-299"}, timeout=timeout / 1000 + 20, trust_env=False)
        if r.status_code == 504:
            return {}  # controller explicitly reports no node passed
        r.raise_for_status()
        data = r.json()
        http_ok = self.confirm_http_success(url, [p["name"] for p in proxies])
        return {p["name"]: data[p["name"]] for p in proxies
                if p["name"] in http_ok and type(data.get(p["name"])) is int and data[p["name"]] > 0}

    def check_one(self, proxy, attempts=2, timeout=10, count_failure=True):
        """Only the score lookup. A failure here never changes connected=True.

        ``count_failure=False`` for nodes that skipped connectivity: their
        failure may just mean the node is down, not that scoring is broken,
        so it must not pause scoring for the rest of the shard."""
        empty = {"measured": False, "score": None, "attempts": 0}
        if not self.cfg.data.get("purity_enabled", True):
            return {**empty, "score_error": "纯净度检测已关闭"}
        if self.score_failures >= 3:
            return {**empty, "score_error": "该检测链路连续三次评分失败，本分片暂停评分"}
        last = ""
        for attempt in range(attempts):
            if STOPPING.is_set():
                break
            try:
                self._select(str(proxy["name"]))
                data = self._info_once(timeout)
                score = data.get("fraudScore")
                if type(score) not in (int, float) or not 0 <= score <= 100:
                    raise ValueError("评分接口没有返回有效分数")
                self.score_failures = 0
                expected = expected_ip(proxy)
                return {"measured": True, "score": int(score), "exit_ip": data.get("ip"),
                        "country": data.get("countryCode", ""), "expected_ip": expected,
                        "match": data.get("ip") == expected if expected else None,
                        "ippure_url": ippure_url(data.get("ip")), "attempts": attempt + 1}
            except Exception as exc:
                last = type(exc).__name__
        if count_failure:
            self.score_failures += 1
        return {**empty, "attempts": attempts, "score_error": last}

    @property
    def ig_enabled(self):
        return bool(self.cfg.data.get("cloudflare_enabled", True)
                    and self.cfg.data.get("cloudflare_ig_enabled", True))

    def check_cloudflare(self, proxy, exit_ip=None):
        """Select once and keep both risk lookups independent of connectivity."""
        empty = {"cf_measured": False, "cf_score": None}
        if not self.cfg.data.get("cloudflare_enabled", True):
            return {**empty, "cf_error": "Cloudflare 检测已关闭"}
        check_ig = self.ig_enabled and self.ig_failures < 3 and not self.ig_client.paused
        if self.cf_failures >= 3 and not check_ig:
            return {**empty, "cf_error": "该检测链路连续三次 CF 检测失败，本分片暂停检测"}
        try:
            self._select(str(proxy["name"]))
        except Exception as exc:
            return {**empty, "cf_error": type(exc).__name__}
        proxy_url = f"http://127.0.0.1:{self.mixed_port}"
        result = self._check_ippure(proxy_url, exit_ip)
        if check_ig and not STOPPING.is_set():
            try:
                result.update(self.ig_client.check(proxy_url, exit_ip or result.get("cf_exit_ip")))
                self.ig_failures = 0
            except CloudflareIPMismatch:
                result["ig_ip_mismatch"] = True
            except Exception as exc:
                self.ig_failures += 1
                log.warning("worker %d: IG risk check failed: %s",
                            self.worker_id, type(exc).__name__)
        return result

    def _check_ippure(self, proxy_url, exit_ip):
        empty = {"cf_measured": False, "cf_score": None}
        if self.cf_failures >= 3:
            return {**empty, "cf_error": "该检测链路连续三次 CF 检测失败，本分片暂停检测"}
        try:
            if self.cf_client is None:
                self.cf_client = CloudflareRiskClient()
            result = self.cf_client.check(proxy_url, expected_ip=exit_ip)
            self.cf_failures = 0
            return result
        except CloudflareIPMismatch:
            self.cf_failures += 1
            return {**empty, "cf_error": "Cloudflare 检测出口 IP 不匹配",
                    "cf_ip_mismatch": True}
        except Exception as exc:
            self.cf_failures += 1
            log.warning("worker %d: IPPure risk check failed: %s",
                        self.worker_id, type(exc).__name__)
            return {**empty, "cf_error": type(exc).__name__}

    def _score_units(self):
        return (int(bool(self.cfg.data.get("purity_enabled", True)))
                + int(bool(self.cfg.data.get("cloudflare_enabled", True)))
                + int(self.ig_enabled))

    def _check_shard(self, shard, worker_id, front=None):
        checker = MihomoChecker(self.cfg, worker_id=worker_id)
        checker.ig_client = self.ig_client
        checker.check_front = front
        checker.progress = self.progress
        if not checker.start(shard):
            raise RuntimeError(f"检测内核 worker {worker_id} 启动失败，请检查端口和内核日志")
        results = {}
        try:
            # The keyword exemption applies only to independent node checks.
            # A backend must verify the whole chain, even if its name matches.
            skipped = {p["name"] for p in shard
                       if front is None and self.cfg.skips_connectivity(p)}
            tested = [p for p in shard if p["name"] not in skipped]
            passed = checker.connection_batch(tested) if tested else {}
            log.info("worker %d: connectivity passed %d/%d, skipped %d; front=%s", worker_id,
                     len(passed), len(tested), len(skipped),
                     front.get("name") if front else "direct")
            for p in shard:
                if STOPPING.is_set():
                    raise RuntimeError("application is shutting down")
                if checker.proc.poll() is not None:
                    raise RuntimeError("检测内核在本轮中途退出")
                skip = p["name"] in skipped
                connected = skip or p["name"] in passed
                rec = {"connected": connected, "delay_ms": passed.get(p["name"]),
                       "measured": False, "score": None, "attempts": 0}
                if skip:
                    rec["connectivity_skipped"] = True
                elif isinstance(checker.connection_samples, dict):
                    rec.update(checker.connection_samples.get(p["name"], {}))
                if front is not None:
                    rec["front_key"] = dedup_key(front)
                if connected:
                    rec.update(checker.check_one(p, count_failure=not skip))
                    check_cf = getattr(type(checker), "check_cloudflare", None)
                    if check_cf:
                        rec.update(check_cf(checker, p, rec.get("exit_ip")))
                else:
                    rec["connectivity_error"] = f"连通性 {rec.get('connectivity_successes', 0)}/{rec.get('connectivity_attempts', 0)} 次通过，未达到严格多数"
                results[dedup_key(p)] = rec
                self.progress(units=self._score_units(), phase="纯净度与 Cloudflare 检测")
            log.info("worker %d: scoring complete, measured %d/%d", worker_id,
                     sum(bool(rec.get("measured")) for rec in results.values()), len(passed))
            return results
        finally:
            checker.stop()
            cf_client = getattr(checker, "cf_client", None)
            if cf_client is not None:
                cf_client.close()

    def _run_stage(self, proxies, front=None):
        if not proxies:
            return {}
        workers = max(1, min(self.cfg.purity_workers, len(proxies)))
        if workers == 1:
            return self._check_shard(proxies, 0, front)
        import concurrent.futures
        results = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(self._check_shard, shard, i, front)
                       for i, shard in enumerate(_shard(proxies, workers))]
            for future in concurrent.futures.as_completed(futures):
                results.update(future.result())  # a broken checker fails the round, never fabricates passes
        return results

    def check_all(self, proxies):
        self.ig_client = IGRiskClient()
        score_units = self._score_units()
        units = int(self.cfg.data.get("connectivity_rounds", 3)) + score_units
        direct = [p for p in proxies if not is_backend(p) or is_udp(p)]
        backends = [p for p in proxies if is_backend(p) and not is_udp(p)]
        self.progress(total=sum(score_units if self.cfg.skips_connectivity(p) else units for p in direct)
                      + len(backends) * units, phase="检测普通节点")
        results = self._run_stage(direct)
        # RackNerd is preferred even when exempt from independent sampling:
        # its availability as a front is established by the full backend chain.
        # Other fallback fronts must have actually passed this round's probes.
        candidates = [p for p in direct if not is_backend(p) and results[dedup_key(p)].get("connected")
                      and (is_racknerd(p) or not results[dedup_key(p)].get("connectivity_skipped"))]
        scored = apply_history(self.cfg, direct, results)
        eligible, _ = filter_by_purity(self.cfg, candidates, scored)
        eligible_keys = {dedup_key(p) for p in eligible}

        def quality(p):
            return (dedup_key(p) not in eligible_keys,
                    results[dedup_key(p)].get("delay_ms") or float("inf"))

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
                        "connectivity_rounds": self.cfg.data.get("connectivity_rounds", 3),
                        "connectivity_url": self.cfg.data.get("connectivity_url") or DELAY_URL,
                        "connectivity_timeout_ms": self.cfg.data.get("connectivity_timeout_ms", 10000)}
        pending = backends
        for index, front in enumerate(candidates):
            if not pending:
                break
            self.progress(add_total=len(pending) * units if index else 0,
                          phase="检测静态节点链路")
            checked = self._run_stage(pending, front)
            results.update(checked)
            pending = [p for p in pending if not checked[dedup_key(p)].get("connected")]
        for p in backends:
            results.setdefault(dedup_key(p), {"connected": False, "connectivity_attempts": 0,
                               "connectivity_error": "本轮没有测通的前置节点，无法验证后置链路",
                               "measured": False, "score": None, "attempts": 0})
        self.summary.update({
            "cloudflare_enabled": bool(self.cfg.data.get("cloudflare_enabled", True)),
            "cloudflare_measured": sum(bool(r.get("cf_measured")) for r in results.values()),
            "cloudflare_unmeasured": sum(
                bool(r.get("connected")) and not r.get("cf_measured")
                for r in results.values()),
            "cloudflare_ip_mismatched": sum(bool(r.get("cf_ip_mismatch"))
                                             for r in results.values()),
            "cloudflare_ig_enabled": self.ig_enabled,
            "ig_measured": sum(bool(r.get("ig_measured")) for r in results.values()),
            "ig_unmeasured": sum(bool(r.get("connected")) and not r.get("ig_measured")
                                 for r in results.values()),
            "ig_ip_mismatched": sum(bool(r.get("ig_ip_mismatch")) for r in results.values()),
            "ig_paused": self.ig_client.paused,
        })
        return results
