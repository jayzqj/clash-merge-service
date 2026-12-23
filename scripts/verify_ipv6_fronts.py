"""Real Mihomo regression for an IPv6 SOCKS5 entry and a chained HTTP gateway."""
import copy
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.config import Config, DEFAULTS
from app.purity import MihomoChecker, build_mihomo_config
from scripts.verify_connectivity import local_front
from scripts.verify_exit_only import local_ports, local_probes


def main():
    binary = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'vendor/clash-merge-mihomo.exe'
    with local_front('::1') as server, tempfile.TemporaryDirectory(prefix='clash-ipv6-front-') as folder:
        base = f'http://127.0.0.1:{server.target}'
        root = Path(folder)
        data = copy.deepcopy(DEFAULTS)
        data.update(mihomo_bin=str(binary), mihomo_workdir=str(root / 'mihomo'),
                    connectivity_url=base + '/ping', connectivity_timeout_ms=1000,
                    check_dns_enabled=False, purity_enabled=False, notify_enabled=False)
        cfg = Config(data=data, path=root / 'config.json')
        front = dict(name='racknerd IPv6 fixture', type='socks5', server='::1', port=server.server_port)
        back = dict(name='静态 domain gateway', type='http', server='localhost', port=server.backend)

        with local_probes(base):
            for ipv6 in (False, True):
                for chain in (False, True):
                    server.counts.clear()
                    mixed, controller = local_ports()
                    cfg.data.update(mihomo_mixed_port=mixed, mihomo_controller_port=controller)
                    checker = MihomoChecker(cfg)
                    checker.check_front = front if chain else None
                    proxy = back if chain else front

                    def config_for_test(*args, **kwargs):
                        doc = build_mihomo_config(*args, **kwargs)
                        doc['hosts'] = {'localhost': '127.0.0.1'}
                        if not ipv6:
                            doc['ipv6'] = False
                        return doc

                    try:
                        with patch('app.purity.build_mihomo_config', side_effect=config_for_test):
                            assert checker.start([proxy]), 'Fixture core did not start'
                        passed = checker.check_connection(proxy) is not None
                        samples = checker.connection_samples[proxy['name']]
                        assert passed == ipv6, (ipv6, chain, samples, server.counts)
                        targets = samples['connectivity_targets']
                        assert len(targets) == (1 if ipv6 else 2), samples
                        assert all(t['attempts'] == 3 and t['successes'] == (3 if ipv6 else 0)
                                   for t in targets), samples
                        expected = {}
                        if ipv6:
                            expected['back' if chain else 'front', '/ping'] = 3
                            if chain:
                                expected['back', 'CONNECT'] = 3
                        assert server.counts == expected, server.counts
                    finally:
                        checker.stop()
            print('PASS: disabled IPv6 rejects entry and chain on both targets, enabled passes 3/3 '
                  'direct and chained through IPv6 SOCKS5 to an IPv4 domain gateway', flush=True)


if __name__ == '__main__':
    main()
