"""Exercise the real detection core against isolated local proxy fixtures."""
from collections import Counter
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import socket
import sys
import tempfile
import threading
import time
from unittest.mock import patch
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.config import Config, DEFAULTS
from app import fixed_exit, purity
from app.fixed_exit import ExitHistory, DYNAMIC, UNKNOWN
from app.merge import dedup_key
from app.purity import MihomoChecker

PRIMARY = Counter({f"/site{i}": 1 for i in range(3)})
EMPTY = PRIMARY + Counter(["/backup0", "/backup1", "/v60", "/v61", "/v62"])
SUCCESS = PRIMARY + PRIMARY + Counter({"/trace": 1})


class LocalProxy(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_CONNECT(self):
        self.send_response(200)
        self.end_headers()
        self.handle_one_request()
        self.close_connection = True

    def do_HEAD(self):
        with self.server.lock:
            self.server.counts[urlsplit(self.path).path] += 1
        time.sleep(0.025)
        self.send_response(self.server.delay_status)
        self.end_headers()

    def do_GET(self):
        path = urlsplit(self.path).path
        with self.server.lock:
            self.server.counts[path] += 1
            unavailable = sum(self.server.counts.values()) <= self.server.misses
        time.sleep(0.025)
        body = b"" if unavailable else self.server.answer
        if path.startswith("/lite/"):
            if self.headers.get("Authorization") != "Bearer fixture-only":
                body = b""
            elif body:
                body = json.dumps(dict(ip=body.decode(), country_code="SG", asn="AS13335")).encode()
        elif self.headers.get("Authorization"):
            self.server.auth_leaked = True
        elif path == "/ipquery":
            body = json.dumps(dict(ip=body.decode())).encode() if self.server.partial else b""
        elif body and path == "/trace":
            body = b"ip=" + body + b"\nloc=US\n"
        if self.server.conflict and self.path.endswith("site2"):
            body = b"9.9.9.9"
        self.send_response(200 if body else 503)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def local_ports():
    for attempt in range(32):
        with ExitStack() as sockets:
            base = 16000 + secrets.randbelow(14000)
            try:
                for port in range(base, base + 4):
                    sockets.enter_context(socket.socket()).bind(("127.0.0.1", port))
            except OSError:
                continue
            return base, base + 2
    raise RuntimeError("No four adjacent local ports available")


@contextmanager
def local_probes(base):
    with ExitStack() as stack:
        urls = set()
        for field, prefix in (("SITES", "site"), ("CN_SITES", "cn"),
                              ("BACKUP_SITES", "backup"), ("IPV6_SITES", "v6")):
            sites = tuple(f"{base}/{prefix}{i}" for i in range(len(getattr(fixed_exit, field))))
            stack.enter_context(patch.object(fixed_exit, field, sites))
            urls.update(sites)
        trace = {key: f"{base}/{key}" for key in fixed_exit.TRACE_SITES}
        stack.enter_context(patch.dict(fixed_exit.TRACE_SITES, trace))
        stack.enter_context(patch.object(fixed_exit, "IPQUERY", base + "/ipquery"))
        for module in (fixed_exit, purity):
            stack.enter_context(patch.object(module, "IPINFO", base + "/lite/me"))
            stack.enter_context(patch.object(module, "IPINFO_LOOKUP", base + "/lite/{ip}"))
        stack.enter_context(patch.object(fixed_exit, "KNOWN_SITES",
                                         urls.union(trace.values(), [fixed_exit.IPQUERY, fixed_exit.IPINFO, base + "/info"])))
        stack.enter_context(patch.object(purity, "FALLBACK_URL", base + "/fallback"))
        # Exercise online attribution even when the developer has installed a local country database.
        stack.enter_context(patch.object(purity, "lookup_mmdb_country", return_value=None))
        for module in (fixed_exit, purity):
            stack.enter_context(patch.object(module, "local_ipv4", return_value=None))
            stack.enter_context(patch.object(module, "local_ipv6", return_value=None))
        yield


def verify(binary):
    with ExitStack() as stack:
        proxies, servers = [], []
        for index in range(8):
            server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), LocalProxy))
            server.lock = threading.Lock()
            server.counts = Counter()
            server.misses = 0
            server.partial = False
            server.auth_leaked = False
            server.delay_status = 503 if index == 0 else 204
            server.conflict = index == 1
            server.answer = b"" if index == 2 else f"8.8.8.{index + 1}".encode()
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            stack.callback(server.shutdown)
            servers.append(server)
            proxies.append(dict(name=f"JP fixture {index}", type="http", server="127.0.0.1", port=server.server_port))
        base = f"http://127.0.0.1:{servers[0].server_port}"
        stack.enter_context(local_probes(base))
        selections = {}
        select = MihomoChecker._select

        def track(checker, name, group=purity.SELECTOR_GROUP):
            select(checker, name, group)
            selections[name] = group

        stack.enter_context(patch.object(MihomoChecker, "_select", track))
        front = {"name": "fixture-front", "type": "direct"}
        for enabled in (True, False):
            selections.clear()
            for server in servers:
                server.counts.clear()
            with tempfile.TemporaryDirectory() as directory:
                mixed, controller = local_ports()
                settings = dict(DEFAULTS, connectivity_enabled=enabled, purity_enabled=False, cloudflare_enabled=False,
                                mihomo_bin=str(binary), mihomo_workdir=directory, mihomo_mixed_port=mixed,
                                mihomo_controller_port=controller, connectivity_url=base + "/ping",
                                check_dns_enabled=False, purity_info_url=base + "/info", exit_lanes_per_worker=2,
                                connectivity_timeout_ms=1000)
                config = Config(settings, Path(directory) / "config.json")
                checker = MihomoChecker(config)
                checker.exit_history = ExitHistory(config)
                started = time.monotonic()
                records = checker._run_stage(proxies, front)
                checker.exit_history.verify(proxies, records)
                elapsed = time.monotonic() - started
                for index, proxy in enumerate(proxies):
                    record = records[dedup_key(proxy)]
                    counts = servers[index].counts
                    assert record["front_key"] == dedup_key(front)
                    expected = Counter({"/ping": 3}) if enabled else Counter()
                    if enabled and index == 0:
                        assert not record["connected"] and proxy["name"] not in selections
                        expected["/fallback"] = 3
                    elif index == 1:
                        assert record.get("exit_rejection") == DYNAMIC and record["exit_early_conflict"], record
                        expected.update(PRIMARY)
                    elif index == 2:
                        assert record.get("exit_rejection") == UNKNOWN, record
                        expected.update(EMPTY)
                    else:
                        assert record.get("fixed_exit") and record["exit_ip"] == servers[index].answer.decode(), (index, counts)
                        assert record["country"] == "US" and record["exit_lookup"] == "trace"
                        expected.update(SUCCESS)
                    assert counts == expected, (index, counts, expected)
                groups = set(selections.values())
                assert len(groups) == 2 and purity.SELECTOR_GROUP not in groups, selections
                assert len(selections) == len(proxies) - int(enabled), selections
                print("PASS", "sampling" if enabled else "fixed exit only", "nodes", len(records),
                      "lanes", len(groups), "requests", sum(sum(s.counts.values()) for s in servers),
                      "elapsed seconds", round(elapsed, 3), flush=True)
                if not enabled:
                    selections.clear()
                    servers[-1].counts.clear()
                    single = checker._run_stage(proxies[-1:], front)
                    checker.exit_history.verify(proxies[-1:], single)
                    assert single[dedup_key(proxies[-1])]["exit_ip"] == servers[-1].answer.decode()
                    assert selections == {proxies[-1]["name"]: purity.SELECTOR_GROUP}
                    assert servers[-1].counts == SUCCESS
                    print("PASS", "single node, main listener only", flush=True)
                    verify_fallback(checker, proxies[4:], servers[4:])
        verify_ipinfo(binary, proxies[3:], servers[3:], base, front)


def verify_ipinfo(binary, proxies, servers, base, front):
    # Each fake proxy supplies a unique address. Bypassing the selector would hit server 0.
    for index, server in enumerate(servers):
        server.counts.clear()
        server.misses = 0
        server.partial = index % 2 == 1
    with tempfile.TemporaryDirectory() as directory, patch.dict(
            os.environ, IPINFO_TOKEN="fixture-only", NO_PROXY="*", no_proxy="*"):
        mixed, controller = local_ports()
        settings = dict(DEFAULTS, connectivity_enabled=False, purity_enabled=False, purity_workers=1,
                        exit_verification="relaxed", exit_policy="any", exit_lanes_per_worker=2,
                        mihomo_bin=str(binary), mihomo_workdir=directory, mihomo_mixed_port=mixed,
                        mihomo_controller_port=controller, check_dns_enabled=False, purity_info_url=base + "/info")
        cfg = Config(settings, Path(directory) / "config.json")
        checker = MihomoChecker(cfg)
        checker.exit_history = ExitHistory(cfg)
        records = checker._run_stage(proxies, front)
        checker._verify_exits(proxies, records)
        for proxy, server in zip(proxies, servers):
            record = records[dedup_key(proxy)]
            ip = server.answer.decode()
            endpoint = "/lite/" + (ip if server.partial else "me")
            assert server.counts == Counter({"/ipquery": 1, endpoint: 1}), server.counts
            assert record["exit_ip"] == ip and record["country"] == "SG"
            assert record["network_source"] == record["exit_lookup"] == "ipinfo"
            assert not server.auth_leaked and "fixture-only" not in str(record)
        # The local target is reachable, but a closed proxy listener must never allow a direct GET.
        with patch.object(checker, "_select"):
            samples = fixed_exit.sample_exit(checker, proxies[0])
        assert not any(ip for row in samples for ip in row)
        assert all(o["status"] == "http_err" and o["error_detail"] == "请求失败"
                   for o in checker.exit_round_observations), checker.exit_site_stats
        print("PASS IPinfo via two lanes, distinct exits, IP and country fallback, NO_PROXY=*", flush=True)


def verify_fallback(checker, proxies, servers):
    checker.cfg.data["purity_workers"] = 2
    fronts = [{"name": f"fixture-front-{index}", "type": "direct", "port": index} for index in range(1, 4)]
    for index, server in enumerate(servers):
        server.counts.clear()
        server.misses = sum(EMPTY.values()) * (1 + index % 2)
    records, pending, attempts, depth = checker._check_backends(proxies, fronts, 1)
    checker.exit_history.verify(proxies, records)
    assert not pending and (attempts, depth) == (10, 3), (len(pending), attempts, depth)
    for proxy, server in zip(proxies, servers):
        record = records[dedup_key(proxy)]
        retries = server.misses // sum(EMPTY.values())
        assert record["front_key"] == dedup_key(fronts[retries])
        assert record.get("fixed_exit") and record["exit_ip"] == server.answer.decode()
        assert record["country"] == "US" and record["exit_lookup"] == "trace"
        assert server.counts == sum([EMPTY] * retries, SUCCESS), server.counts
    print("PASS", "two workers, verified fallback chains", len(records), "attempts", attempts, flush=True)


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "vendor/clash-merge-mihomo.exe")
