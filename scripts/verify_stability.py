"""Real core integration: independent samples with deterministic failures."""
from contextlib import ExitStack
import copy
from pathlib import Path
import sys
import tempfile
import time
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.config import Config, DEFAULTS
from app.purity import MihomoChecker
from scripts.verify_connectivity import Fixture, local_front
from scripts.verify_exit_only import local_ports, local_probes


class Intermittent(Fixture):
    def do_HEAD(self):
        path = urlsplit(self.path).path
        self.count(path)
        index = self.server.counts[self.route, path]
        time.sleep(0.01)
        self.send_response(204 if index <= self.server.successes else 503)
        self.end_headers()


def main():
    binary = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'vendor/clash-merge-mihomo.exe'
    for rounds in (3, 5):
        for batch in (True, False):
            with ExitStack() as stack:
                folder = stack.enter_context(tempfile.TemporaryDirectory(prefix='clash-stability-'))
                nodes = []
                servers = {}
                for name, successes in [('stable', rounds), ('majority', rounds // 2 + 1), ('flaky', 1)]:
                    server = stack.enter_context(local_front(handler=Intermittent))
                    server.successes = successes
                    servers[name] = server
                    nodes.append(dict(name=name, type='socks5', server='127.0.0.1', port=server.server_port))
                target = servers['stable'].target
                for server in servers.values():
                    server.ports = {target: 'front'}
                base = f'http://127.0.0.1:{target}'
                stack.enter_context(local_probes(base))
                mixed, controller = local_ports()
                cfg = Config(copy.deepcopy(DEFAULTS), Path(folder) / 'config.json')
                cfg.data.update(mihomo_bin=str(binary), mihomo_workdir=folder, purity_enabled=False,
                                mihomo_mixed_port=mixed, mihomo_controller_port=controller,
                                connectivity_rounds=rounds, purity_delay_screen=batch, check_dns_enabled=False,
                                connectivity_url=base + '/ping', connectivity_timeout_ms=1000)
                checker = MihomoChecker(cfg)
                stack.callback(checker.stop)
                assert checker.start(nodes), 'core failed to start'
                passed = checker.connection_batch(nodes)
                assert set(passed) == {'stable', 'majority'}, (passed, checker.connection_samples)
                for name, server in servers.items():
                    expected = {('front', '/ping'): rounds}
                    if name == 'flaky':
                        expected['front', '/fallback'] = rounds
                    assert server.counts == expected, (name, server.counts)
                    targets = checker.connection_samples[name]['connectivity_targets']
                    assert len(targets) == len(expected), targets
                    assert all(t['attempts'] == rounds and t['successes'] == server.successes
                               for t in targets), targets
                print(f'PASS: {rounds} samples per target, batch={batch}, majority retained, '
                      'only flaky retried and rejected', flush=True)


if __name__ == '__main__':
    main()
