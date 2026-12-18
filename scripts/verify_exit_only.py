"""Exercise the real detection core against isolated local proxy fixtures."""
from collections import Counter
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import secrets
import socket
import sys
import tempfile
import threading
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.config import Config, DEFAULTS
from app.fixed_exit import ExitHistory, DYNAMIC, UNKNOWN
from app.merge import dedup_key
from app.purity import MihomoChecker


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
            self.server.counts["delay"] += 1
        time.sleep(0.025)
        self.send_response(self.server.delay_status)
        self.end_headers()

    def do_GET(self):
        with self.server.lock:
            self.server.counts["exit"] += 1
            unavailable = self.server.counts["exit"] <= self.server.misses
        time.sleep(0.025)
        body = b"" if unavailable else self.server.answer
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


def verify(binary):
    with ExitStack() as stack:
        proxies, servers = [], []
        for index in range(8):
            server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), LocalProxy))
            server.lock = threading.Lock()
            server.counts = Counter()
            server.misses = 0
            server.delay_status = 503 if index == 0 else 204
            server.conflict = index == 1
            server.answer = b"" if index == 2 else f"8.8.8.{index + 1}".encode()
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            stack.callback(server.shutdown)
            servers.append(server)
            proxies.append(dict(name=f"JP fixture {index}", type="http", server="127.0.0.1", port=server.server_port))
        stack.enter_context(patch("app.fixed_exit.SITES", tuple(f"http://127.0.0.1:80/site{index}" for index in range(3))))
        for enabled in (True, False):
            for server in servers:
                server.counts.clear()
            with tempfile.TemporaryDirectory() as directory:
                mixed, controller = local_ports()
                settings = dict(DEFAULTS, connectivity_enabled=enabled, purity_enabled=False, cloudflare_enabled=False,
                                mihomo_bin=str(binary), mihomo_workdir=directory, mihomo_mixed_port=mixed,
                                mihomo_controller_port=controller, connectivity_url="http://127.0.0.1:80/ping",
                                connectivity_timeout_ms=1000)
                config = Config(settings, Path(directory) / "config.json")
                checker = MihomoChecker(config)
                checker.exit_history = ExitHistory(config)
                started = time.monotonic()
                records = checker._run_stage(proxies, {"name": "fixture-front", "type": "direct"})
                checker.exit_history.verify(proxies, records)
                elapsed = time.monotonic() - started
                for index, proxy in enumerate(proxies):
                    record = records[dedup_key(proxy)]
                    counts = servers[index].counts
                    assert counts["delay"] == (3 if enabled else 0), (index, counts)
                    if enabled and index == 0:
                        assert not record["connected"] and not counts["exit"]
                    elif index == 1:
                        assert record.get("exit_rejection") == DYNAMIC and counts["exit"] == 3, (index, counts)
                    elif index == 2:
                        assert record.get("exit_rejection") == UNKNOWN and counts["exit"] == (6 if enabled else 3)
                    else:
                        assert record.get("fixed_exit") and record["exit_ip"] == servers[index].answer.decode(), (index, counts)
                        assert counts["exit"] == 6
                print("PASS", "sampling" if enabled else "fixed exit only", "nodes", len(records),
                      "delay requests", sum(server.counts["delay"] for server in servers),
                      "exit requests", sum(server.counts["exit"] for server in servers),
                      "elapsed seconds", round(elapsed, 3), flush=True)
                if not enabled:
                    servers[-1].counts.clear()
                    single = checker._run_stage(proxies[-1:], {"name": "fixture-front", "type": "direct"})
                    checker.exit_history.verify(proxies[-1:], single)
                    assert single[dedup_key(proxies[-1])]["exit_ip"] == servers[-1].answer.decode()
                    assert servers[-1].counts == {"exit": 6}
                    print("PASS", "single node, main listener only", flush=True)
                    verify_fallback(checker, proxies[4:], servers[4:])


def verify_fallback(checker, proxies, servers):
    checker.cfg.data["purity_workers"] = 2
    fronts = [{"name": f"fixture-front-{index}", "type": "direct", "port": index} for index in range(1, 4)]
    for index, server in enumerate(servers):
        server.counts.clear()
        server.misses = 3 if index % 2 == 0 else 6
    records, pending, attempts, depth = checker._check_backends(proxies, fronts, 1)
    checker.exit_history.verify(proxies, records)
    assert not pending and (attempts, depth) == (10, 3), (len(pending), attempts, depth)
    for proxy, server in zip(proxies, servers):
        record = records[dedup_key(proxy)]
        assert record["front_key"] == dedup_key(fronts[server.misses // 3])
        assert record.get("fixed_exit") and record["exit_ip"] == server.answer.decode()
        assert server.counts == {"exit": server.misses + 6}, server.counts
    print("PASS", "two workers, verified fallback chains", len(records), "attempts", attempts, flush=True)


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "vendor/clash-merge-mihomo.exe")
