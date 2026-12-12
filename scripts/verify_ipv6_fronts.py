"""Real Mihomo regression: an IPv6 entry must work as a static node's front."""
import copy
from http.server import ThreadingHTTPServer
from pathlib import Path
import socket
import sys
import tempfile
import threading
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.config import Config, DEFAULTS
from app.purity import MihomoChecker, build_mihomo_config
from scripts.verify_connectivity import Fixture, free_port


class IPv6HTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def main():
    binary = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'vendor/clash-merge-mihomo.exe'
    target = ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
    front_server = IPv6HTTPServer(('::1', 0), Fixture)
    servers = [target, front_server]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory(prefix='clash-ipv6-front-') as folder:
            root = Path(folder)
            data = copy.deepcopy(DEFAULTS)
            data.update(mihomo_bin=str(binary), mihomo_workdir=str(root / 'mihomo'),
                        mihomo_mixed_port=free_port(), mihomo_controller_port=free_port(),
                        connectivity_url=f'http://127.0.0.1:{target.server_port}/ping',
                        connectivity_timeout_ms=1000, connectivity_rounds=3,
                        purity_enabled=False, notify_enabled=False)
            cfg = Config(data=data, path=root / 'config.json')
            front = {'name': 'racknerd IPv6 fixture', 'type': 'http', 'server': '::1', 'port': front_server.server_port}
            back = {'name': '静态 domain gateway', 'type': 'http', 'server': 'localhost', 'port': target.server_port}
            results = []
            for ipv6 in (False, True):
                for chain in (False, True):
                    cfg.data.update(mihomo_mixed_port=free_port(), mihomo_controller_port=free_port())
                    checker = MihomoChecker(cfg)
                    checker.check_front = front if chain else None
                    proxy = back if chain else front

                    def config_for_test(*args, **kwargs):
                        doc = build_mihomo_config(*args, **kwargs)
                        if not ipv6:
                            doc['ipv6'] = False  # Reproduce the old configuration.
                        return doc

                    try:
                        with patch('app.purity.build_mihomo_config', side_effect=config_for_test):
                            assert checker.start([proxy]), 'Fixture core did not start'
                        passed = checker.check_connection(proxy) is not None
                        assert passed == ipv6, (ipv6, chain, checker.connection_samples)
                        samples = checker.connection_samples[proxy['name']]
                        assert samples['connectivity_attempts'] == 3, samples
                        if ipv6:
                            assert samples['connectivity_successes'] == 3, samples
                        results.append((ipv6, chain, passed))
                    finally:
                        checker.stop()
            assert Fixture.connects >= 6, 'Expected IPv6 front and nested CONNECT traffic'
            print('PASS: disabled IPv6 rejects entry and chain; fixed configuration passes 3/3 direct '
                  'and chained samples through an IPv6 front with an IPv4 domain gateway', flush=True)
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


if __name__ == '__main__':
    main()
