"""Real Mihomo integration with a loopback SOCKS5 front and HTTP backend."""
import asyncio
from collections import Counter
from contextlib import ExitStack, contextmanager
import copy
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
from unittest.mock import AsyncMock, patch
from urllib.parse import urlsplit

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.config import Config, DEFAULTS
from app import pipeline
from app.schedule import now_cst
from scripts.verify_exit_only import local_ports, local_probes


class Fixture(BaseHTTPRequestHandler):
    """Terminate SOCKS locally. Only the backend destination accepts nested CONNECT."""
    def log_message(self, *_):
        pass

    def handle(self):
        self.connection.settimeout(5)
        greeting = self.rfile.read(2)
        if not greeting or greeting[0] != 5 or b'\0' not in self.rfile.read(greeting[1]):
            return
        self.wfile.write(b'\x05\x00')
        request = self.rfile.read(4)
        if request[:3] != b'\x05\x01\x00':
            return
        if request[3] == 1:
            host = socket.inet_ntoa(self.rfile.read(4))
        elif request[3] == 3:
            host = self.rfile.read(self.rfile.read(1)[0]).decode()
        else:
            return
        port = int.from_bytes(self.rfile.read(2), 'big')
        if host not in ('127.0.0.1', 'localhost') or port not in self.server.ports:
            return
        self.route = self.server.ports[port]
        self.wfile.write(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00')
        self.handle_one_request()

    def count(self, path):
        with self.server.lock:
            self.server.counts[self.route, path] += 1

    def do_CONNECT(self):
        if self.route != 'back' or self.path != f'127.0.0.1:{self.server.target}':
            self.send_error(403)
            return
        self.count('CONNECT')
        self.send_response(200)
        self.end_headers()
        self.handle_one_request()

    def do_HEAD(self):
        self.count(urlsplit(self.path).path)
        time.sleep(0.01)
        self.send_response(503 if self.server.connectivity_down else 204)
        self.end_headers()

    def do_GET(self):
        path = urlsplit(self.path).path
        self.count(path)
        ip = '8.8.8.1' if self.route == 'front' else '8.8.8.2'
        if path == '/info':
            body = json.dumps(dict(ip=ip, fraudScore=5, countryCode='JP')).encode()
        elif path == '/trace':
            body = f'ip={ip}\nloc=JP\n'.encode()
        elif path in ('/site0', '/site1', '/site2'):
            body = ip.encode()
        else:
            self.send_error(404)
            return
        self.send_response(503 if path == '/info' and self.server.score_down else 200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def local_front(host='127.0.0.1', handler=Fixture):
    class Server(ThreadingHTTPServer):
        address_family = socket.AF_INET6 if host == '::1' else socket.AF_INET

    with ExitStack() as stack:
        server = stack.enter_context(Server((host, 0), handler))
        server.ports = {}
        # Bound, non-listening ports make a direct bypass fail.
        for route in ('front', 'back', 'dead'):
            sock = stack.enter_context(socket.socket())
            sock.bind(('127.0.0.1', 0))
            server.ports[sock.getsockname()[1]] = route
        server.target, server.backend, server.dead = server.ports
        del server.ports[server.dead]
        server.lock = threading.Lock()
        server.counts = Counter()
        server.score_down = server.connectivity_down = False
        threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
        stack.callback(server.shutdown)
        yield server


async def main():
    binary = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'vendor/clash-merge-mihomo.exe'
    with local_front() as server, tempfile.TemporaryDirectory(prefix='clash-connectivity-') as folder:
        base = f'http://127.0.0.1:{server.target}'
        root = Path(folder)
        (root / 'output').mkdir()
        mixed, controller = local_ports()
        cfg = Config(data=copy.deepcopy(DEFAULTS), path=root / 'config.json')
        cfg.data.update(notify_enabled=False, execution_start='00:00', execution_end='23:59',
                        subscriptions=[{'id': 'fixture', 'url': base}], output_path=str(root / 'output' / 'out.yaml'),
                        mihomo_bin=str(binary), mihomo_workdir=str(root / 'mihomo'), purity_workers=1,
                        mihomo_mixed_port=mixed, mihomo_controller_port=controller, check_dns_enabled=False,
                        connectivity_url=base + '/ping', connectivity_timeout_ms=1000, purity_info_url=base + '/info',
                        ini_url=base + '/rules', exit_lanes_per_worker=2)
        nodes = [dict(name='JP front', type='socks5', server='127.0.0.1', port=server.server_port),
                 dict(name='JP 静态 backend', type='http', server='127.0.0.1', port=server.backend),
                 dict(name='JP dead', type='socks5', server='127.0.0.1', port=server.dead)]
        ini = '[custom]\ncustom_proxy_group=Test`select`.*\nruleset=Test,[]FINAL\n'

        def published():
            return yaml.safe_load(Path(cfg.output_path).read_text(encoding='utf-8'))['proxies']

        async def run():
            server.counts.clear()
            report = await pipeline.run_pipeline(cfg, pipeline.ServiceState())
            assert report['ok'] and report['connectivity_passed'] == 2, report
            proxies = published()
            assert len(proxies) == 2, proxies
            front = next(p for p in proxies if p['port'] == server.server_port)
            back = next(p for p in proxies if p['port'] == server.backend)
            assert back['dialer-proxy'] == front['name']
            for route in ('front', 'back'):
                assert server.counts[route, '/ping'] == 3, server.counts
                for i in range(3):
                    assert server.counts[route, f'/site{i}'] == 2, server.counts
            assert server.counts['back', 'CONNECT'] == sum(
                n for (route, path), n in server.counts.items() if route == 'back' and path != 'CONNECT'
            ), server.counts
            return report

        with local_probes(base), patch.object(pipeline, 'fetch_subscription', AsyncMock(
                side_effect=lambda *args, **kwargs: copy.deepcopy(nodes))), patch.object(
                pipeline, 'fetch_text_cached', AsyncMock(return_value=(ini, False))):
            first = await run()
            assert first['purity_measured'] == 2, first
            before = published()
            reapplied = await pipeline.reapply_rules(cfg, pipeline.ServiceState())
            assert reapplied['ok'], reapplied
            assert before == published(), 'Reapply changed the verified chain'
            server.score_down = True
            tomorrow = now_cst() + timedelta(days=1)
            with patch('app.exit_probe.now_cst', return_value=tomorrow), patch('app.score_cache.now_cst', return_value=tomorrow):
                down = await run()
            assert down['purity_measured'] == 0 and down['purity_cache_fallback'] == 2, down
            assert all(server.counts[route, '/info'] > 0 for route in ('front', 'back')), server.counts
            cfg.data['purity_enabled'] = False
            await run()
            assert not any(path == '/info' for _, path in server.counts)
            server.connectivity_down = True
            server.counts.clear()
            rejected = await pipeline.run_pipeline(cfg, pipeline.ServiceState())
            assert rejected['ok'] and rejected['connectivity_passed'] == 0, rejected
            assert server.counts['front', '/fallback'] >= 3, server.counts
            assert published() == []
            print('PASS: SOCKS5 front, nested HTTP backend, dead node, pinned reapply, two historical scores '
                  'on outage, scoring disabled, primary and fallback 503 publish empty output', flush=True)


if __name__ == '__main__':
    asyncio.run(main())
