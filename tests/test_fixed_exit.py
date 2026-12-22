import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from urllib.parse import unquote

from app.fixed_exit import (CN_SITES, IPQUERY, IPV6_SITES, SITES, CHANGED, DYNAMIC, UNKNOWN,
                            ExitHistory, best_per_exit, public_ipv4, sample_exit)
from app.merge import dedup_key
from app.converter import exclude_match_name
from app.output_names import append_ipv4_names
from app.v2rayn import share_link
from app.notify import failure_text, send_wechat, success_text
from app.config import Config, DEFAULTS
from app.purity import MihomoChecker


class FixedExitTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.cfg = SimpleNamespace(path=Path(directory.name) / 'config.json')
        self.node = dict(name='first', type='http', port=443, server='example.org')

    def verify(self, samples):
        record = dict(connected=True, exit_samples=samples)
        ExitHistory(self.cfg).verify([self.node], {dedup_key(self.node): record})
        return record

    def test_relaxed_requires_current_public_evidence(self):
        self.cfg.data = {'exit_verification': 'relaxed', 'exit_policy': 'any'}
        history = ExitHistory(self.cfg)
        for record in (dict(exit_samples=[['8.8.8.8']]), dict(trace_ip='8.8.8.8'),
                       dict(exit_ip_sites={'8.8.8.8': [SITES[0]]}),
                       dict(measured=True, exit_ip='8.8.8.8')):
            self.assertEqual(history.evaluate(self.node, record), (None, ['8.8.8.8']))
        for record in (dict(exit_ip='8.8.8.8', score_source='daily'), dict(trace_ip='127.0.0.1'),
                       dict(exit_ip_sites={'8.8.8.8': ['https://example.invalid']}),
                       dict(cf_measured=True, cf_exit_ip='8.8.8.8'),
                       dict(ig_exit_ip='8.8.8.8', ig_measured=True)):
            self.assertEqual(history.evaluate(self.node, record), (UNKNOWN, []))
        self.assertEqual(self.verify([['2606:4700:4700::1111']])['exit_ip'], '2606:4700:4700::1111')

    def test_relaxed_still_applies_rotation_policy_and_local_guard(self):
        self.cfg.data = {'exit_verification': 'relaxed', 'exit_policy': 'fixed'}
        history = ExitHistory(self.cfg)
        history.local_ip = '8.8.8.8'
        self.assertEqual(history.evaluate(self.node, dict(front_key='front', trace_ip='8.8.8.8'))[0], UNKNOWN)
        self.assertEqual(history.evaluate(self.node, dict(exit_samples=[['1.1.1.1', '1.1.1.2']]))[0], DYNAMIC)
        history.policy = 'any'
        self.assertIsNone(history.evaluate(self.node, dict(exit_samples=[['1.1.1.1', '1.1.1.2']]))[0])

    def test_optional_never_admits_skipped_or_failed_checks(self):
        self.cfg.data = {'exit_verification': 'optional'}
        history = ExitHistory(self.cfg)
        for record in (dict(connected=True, connectivity_skipped=True), dict(connected=False),
                       dict(connected=True, exit_only=True)):
            history.verify([self.node], {dedup_key(self.node): record})
            self.assertFalse(record.get('exit_unverified'))
        self.assertTrue(self.verify([])['exit_unverified'])
        self.assertFalse(history.entries)
        cfg = Config(data={**DEFAULTS, 'exit_verification': 'optional', 'connectivity_enabled': False})
        self.assertTrue(any('独立连通性' in error for error in cfg.validate()))

    def test_ipquery_first_reuses_matching_country_and_network(self):
        cfg = Config(dict(DEFAULTS, exit_verification='optional', exit_policy='any',
                          purity_enabled=False), self.cfg.path)
        checker = MihomoChecker(cfg)
        checker.exit_history = ExitHistory(cfg)
        for ip in ('8.8.8.8', '2606:4700::1'):
            with self.subTest(ip=ip), patch.object(checker, '_select'), \
                    patch.object(checker, '_score_session') as session, patch.object(checker, '_query_exit') as trace:
                get = session.return_value.__enter__.return_value.get
                get.return_value.status_code = 200
                get.return_value.json.return_value = {
                    'ip': ip, 'location': {'country_code': 'jp'},
                    'isp': {'asn': 'AS15169', 'org': 'Test ISP'}, 'risk': {'risk_score': 99},
                }
                record = dict(connected=True)
                self.assertIsNone(checker._precheck_exit(checker, self.node, record))
                checker._score_connected(checker, self.node, record)
                checker.exit_history.verify([self.node], {dedup_key(self.node): record})
                get.assert_called_once_with(IPQUERY)
                trace.assert_not_called()
                self.assertEqual((record['exit_lookup'], record['country'], record['exit_ip']), ('ipquery', 'JP', ip))
                self.assertEqual((record['network_source'], record['asn'], record['as_organization']),
                                 ('ipquery', 15169, 'Test ISP'))
                self.assertIsNone(record.get('score'))
                self.assertEqual(record['exit_observations'][0]['site_url'], IPQUERY)

    @patch('app.fixed_exit.local_ipv4', return_value='8.8.8.8')
    def test_ipquery_bad_or_local_response_uses_independent_sites(self, local):
        checker = MagicMock(exit_verification='optional', exit_policy='any')
        get = checker._score_session.return_value.__enter__.return_value.get
        for response, status in (
            (SimpleNamespace(status_code=429), 'http_err'),
            (SimpleNamespace(status_code=200, json=lambda: []), 'invalid'),
            (SimpleNamespace(status_code=200, json=lambda: {'ip': '10.0.0.1'}), 'invalid'),
            (SimpleNamespace(status_code=200, json=lambda: {'ip': local.return_value}), 'local_ip'),
            (TimeoutError(), 'timeout'),
        ):
            def query(url):
                if url == IPQUERY:
                    if isinstance(response, Exception):
                        raise response
                    return response
                return SimpleNamespace(status_code=200, text='1.1.1.1')

            with self.subTest(status=status):
                get.side_effect = query
                samples = sample_exit(checker, self.node)
                self.assertIsNone(checker.ipquery_result)
                self.assertEqual(checker.exit_round_observations[0]['status'], status)
                self.assertEqual(samples[0][1:], ['1.1.1.1', '1.1.1.1'])
                self.assertEqual(set(checker.exit_site_stats), {IPQUERY, *SITES[:2]})

    def test_ipquery_retries_empty_backup_round_and_keeps_ipv4_priority(self):
        checker = MagicMock(exit_verification='optional', exit_policy='any')
        get = checker._score_session.return_value.__enter__.return_value.get
        replies = {SITES[0]: iter(['bad', '1.1.1.1']), IPV6_SITES[0]: iter(['2606:4700::1'])}

        def query(url):
            if url not in replies:
                raise TimeoutError()
            return SimpleNamespace(status_code=200, text=next(replies[url]))

        get.side_effect = query
        self.cfg.data = {'exit_verification': 'optional', 'exit_policy': 'any'}
        samples = sample_exit(checker, self.node)
        self.assertEqual(self.verify(samples)['exit_ip'], '1.1.1.1')
        self.assertEqual(checker.exit_site_stats[SITES[0]], {'无效地址': 1, '有效': 1})
        self.assertEqual(checker.exit_site_stats[IPQUERY], {'超时': 1})

    def test_optional_rejects_local_only_but_keeps_missing_after_real_connectivity(self):
        self.cfg.data = {'exit_verification': 'optional', 'exit_policy': 'any'}
        history = ExitHistory(self.cfg)
        history.local_ip = '8.8.8.8'
        for record in (dict(connected=True, exit_samples=[['8.8.8.8', None]]),
                       dict(connected=True, front_key='front', exit_ip_sites={'8.8.8.8': [IPQUERY]})):
            history.verify([self.node], {dedup_key(self.node): record})
            self.assertEqual(record['exit_rejection'], UNKNOWN)
            self.assertTrue(record['exit_local_only'])
            self.assertFalse(record.get('exit_unverified'))
            self.assertNotIn('exit_ip', record)
        self.assertTrue(self.verify([[None, None]])['exit_unverified'])

    def test_local_ippure_mismatch_does_not_poison_current_or_past_exit(self):
        self.cfg.data = {'exit_verification': 'optional', 'exit_policy': 'fixed'}
        history = ExitHistory(self.cfg)
        local = history.local_ip = '8.8.8.8'
        external = '1.1.1.1'
        identity = history.identity(self.node)
        history.entries[identity] = dict(status='changed', ips=[local, external],
                                         ip_sites={local: [SITES[1]], external: [SITES[0]]})
        self.assertFalse(history.known_dynamic(self.node))
        record = dict(connected=True, front_key='front', exit_ip=external, exit_samples=[[external]],
                      purity_ip_mismatch=True, purity_mismatch_ip=local)
        history.verify([self.node], {dedup_key(self.node): record})
        self.assertTrue(record['fixed_exit'])
        self.assertEqual(record['observed_ips'], [external])
        self.assertEqual(history.entries[identity]['ip_sites'], {external: [SITES[0]]})
        self.assertEqual(history.evaluate(self.node, dict(exit_samples=[['9.9.9.9']]))[0], CHANGED)
        history.policy = 'subnet'
        self.assertEqual(history.evaluate(self.node, dict(exit_samples=[['9.9.9.9']]))[0], CHANGED)
        history.policy = 'any'
        record = dict(exit_samples=[[external]], purity_ip_mismatch=True, purity_mismatch_ip='2606:4700::1')
        self.assertEqual(history.evaluate(self.node, record), (None, [external]))
        history.verification = 'strict'
        self.assertEqual(history.evaluate(self.node, record)[0], DYNAMIC)

    def test_independent_sessions_and_public_addresses(self):
        checker = MagicMock()
        response = checker._score_session.return_value.__enter__.return_value.get.return_value
        response.status_code = 200
        response.text = '8.8.8.8\n'
        result = self.verify(sample_exit(checker, self.node))
        self.assertEqual(checker._score_session.call_count, 6)
        checker._select.assert_called_once_with('first')
        self.assertEqual(result['exit_ip'], '8.8.8.8')
        for invalid in ('127.0.0.1', '::1', '10.1.1.1', 'bad', '224.0.0.1'):
            self.assertIsNone(public_ipv4(invalid))

    def test_ipv6_and_backup_providers_need_independent_votes(self):
        checker = MagicMock()
        checker.exit_policy = 'subnet'
        query = checker._score_session.return_value.__enter__.return_value.get
        replies = {'https://api.ipify.org': '1.1.1.1', 'https://api6.ipify.org': '2606:4700::1'}
        query.side_effect = lambda url: SimpleNamespace(status_code=200, text=replies.get(url, 'bad'))
        self.assertEqual(self.verify(sample_exit(checker, self.node))['exit_rejection'], UNKNOWN)
        replies['https://ipv6.ip.sb/ip'] = '2606:4700:0:0:0:0:0:1'
        self.assertEqual(self.verify(sample_exit(checker, self.node))['exit_ip'], '2606:4700::1')
        replies['https://v4.ident.me'] = '1.1.1.1'
        self.assertEqual(self.verify(sample_exit(checker, self.node))['exit_ip'], '1.1.1.1')
        self.assertEqual(self.verify([['2606:4700::2'] * 2] * 2)['exit_rotation'], 'subnet')
        self.assertEqual(self.verify([['2606:4700:1::1'] * 2] * 2)['exit_rejection'], CHANGED)

    @patch('app.fixed_exit.local_ipv4', return_value='8.8.8.8')
    def test_mainland_retry_ignores_local_vote_and_requires_repeated_sites(self, local):
        self.node['name'] = '中国 - 深圳 - 2'
        checker = MagicMock(exit_policy='subnet')
        query = checker._score_session.return_value.__enter__.return_value.get
        replies = {SITES[0]: local.return_value, SITES[1]: '1.1.1.1', CN_SITES[0]: '1.1.1.1'}

        def respond(url):
            if url == CN_SITES[1]:
                raise TimeoutError()
            return SimpleNamespace(status_code=200, text=replies.get(url, 'bad'))

        query.side_effect = respond
        samples = sample_exit(checker, self.node)
        self.assertEqual(self.verify(samples)['exit_ip'], '1.1.1.1')
        self.assertEqual(checker.exit_site_stats[CN_SITES[1]], {'超时': 2})
        self.assertEqual(checker.exit_site_stats[SITES[0]], {'本机地址': 2})
        self.node['name'] = '192.0.2.1:1080'
        self.assertEqual(self.verify(sample_exit(checker, self.node))['exit_ip'], '1.1.1.1')
        replies.pop(SITES[1])
        self.assertEqual(self.verify(sample_exit(checker, self.node))['exit_rejection'], UNKNOWN)
        replies[SITES[1]] = '9.9.9.9'
        self.assertEqual(self.verify(sample_exit(checker, self.node))['exit_rejection'], DYNAMIC)

    def test_invalid_or_mixed_ipv6_never_passes(self):
        self.cfg.data = {'exit_policy': 'any'}
        for value in ['::1', 'fe80::2', 'fc00::1', 'ff02::1', '2001:db8::1', '::ffff:8.8.8.8', '1.1.1.1']:
            self.assertEqual(self.verify([['2606:4700::1', value]] * 2)['exit_rejection'], UNKNOWN)

    def test_history_survives_restart_and_rejects_missing_samples(self):
        stable = [['1.1.1.1', None, '1.1.1.1']] * 2
        self.assertTrue(self.verify(stable)['fixed_exit'])
        self.assertEqual(self.verify([])['exit_rejection'], UNKNOWN)
        self.assertEqual(self.verify([stable[0], ['1.1.1.1', '1.1.1.1', None]])['exit_rejection'], UNKNOWN)
        self.node['name'] = 'renamed'
        self.assertEqual(self.verify([['8.8.8.8'] * 3] * 2)['exit_rejection'], CHANGED)
        self.assertEqual(self.verify(stable)['exit_rejection'], CHANGED)

    def test_subnet_rotation_and_history_policy_changes(self):
        first, second = '8.8.8.8', '8.8.8.9'
        samples = [[first, second, None], [second, first, None]]
        self.assertTrue(self.verify(samples)['dynamic_exit_passed'])
        self.assertFalse(ExitHistory(self.cfg).known_dynamic(self.node))
        self.cfg.data = {'exit_policy': 'fixed'}
        self.assertTrue(ExitHistory(self.cfg).known_dynamic(self.node))
        self.cfg.data['exit_policy'] = 'subnet'
        self.assertEqual(self.verify([['1.1.1.1'] * 3] * 2)['exit_rejection'], CHANGED)
        self.assertTrue(ExitHistory(self.cfg).known_dynamic(self.node))
        self.cfg.data['exit_policy'] = 'any'
        self.assertFalse(ExitHistory(self.cfg).known_dynamic(self.node))
        self.assertTrue(self.verify([[first] * 3, ['1.1.1.1'] * 3])['dynamic_exit_passed'])

    def test_any_requires_two_matching_sources_across_rounds(self):
        self.cfg.data = {'exit_policy': 'any'}
        first = ['8.8.8.8', '1.1.1.1', None]
        for samples in ([], [first], [first, [None] * 3], [first, [None, '1.1.1.1', '8.8.8.8']],
                        [first, ['10.0.0.1', '1.1.1.1', None]]):
            self.assertEqual(self.verify(samples)['exit_rejection'], UNKNOWN)

    async def test_rotation_names_follow_history_and_group_references(self):
        self.node.update(name='5% 🇺🇸 美国 sample', type='socks5')
        self.cfg.data = {'exit_policy': 'any'}
        stable = [['8.8.8.8'] * 3] * 2
        for samples, marker in [(stable, ''), ([stable[0], ['8.8.8.9'] * 3], '🔄 '),
                                (stable, '🔄 '), ([['1.1.1.1'] * 3] * 2, '⚠️ '), (stable, '⚠️ ')]:
            record = self.verify(samples)
            group = {'name': 'group', 'proxies': [self.node['name']]}
            doc = {'proxies': [self.node], 'proxy-groups': [group]}
            await append_ipv4_names(doc, {dedup_key(self.node): record})
            expected = f"5% 🇺🇸 美国 {marker}sample {record['exit_ip']}"
            self.assertEqual(self.node['name'], expected)
            self.assertEqual(group['proxies'], [expected])
            self.assertEqual(unquote(share_link(self.node).split('#')[-1]), expected)
            self.assertEqual(exclude_match_name(expected), f"🇺🇸 美国 sample {record['exit_ip']}")

    def test_single_conflict_excludes(self):
        self.assertEqual(self.verify([['1.1.1.1'] * 3, ['1.1.1.1', '1.1.1.1', '8.8.8.8']])['exit_rejection'], DYNAMIC)

    @patch('app.fixed_exit.local_ipv4', return_value='23.238.2.198')
    def test_local_outlier_needs_two_independent_repeated_votes(self, route):
        local = route.return_value
        remote = '8.209.236.164'
        checker = MagicMock()
        query = checker._score_session.return_value.__enter__.return_value.get
        query.side_effect = lambda url: SimpleNamespace(status_code=200, text=local if 'amazonaws' in url else remote)
        self.assertEqual(self.verify(sample_exit(checker, self.node))['exit_ip'], remote)
        self.assertEqual(query.call_count, 6)
        self.assertEqual(self.verify([[local, remote, None]] * 2)['exit_rejection'], UNKNOWN)
        self.assertEqual(self.verify([[local] * 3] * 2)['exit_rejection'], UNKNOWN)
        self.assertFalse(ExitHistory(self.cfg).known_dynamic(self.node))
        result = self.verify([[local, remote, '1.1.1.1']])
        self.assertEqual(result['exit_rejection'], DYNAMIC)
        self.assertEqual(result['observed_ips'], ['1.1.1.1', remote])

    @patch('app.fixed_exit.local_ipv4', return_value='23.238.2.198')
    def test_dual_stack_racknerd_keeps_repeated_ipv4_for_front_only(self, route):
        checker = MagicMock()
        query = checker._score_session.return_value.__enter__.return_value.get
        query.side_effect = lambda url: SimpleNamespace(status_code=200, text=(
            '2606:4700:4700::1111' if url in IPV6_SITES else route.return_value))
        proxy = dict(self.node, name='tu5-RackNerd')
        samples = sample_exit(checker, proxy)
        history = ExitHistory(self.cfg)
        self.assertEqual(history.evaluate(proxy, dict(exit_samples=samples)), (None, [route.return_value]))
        self.assertEqual(history.evaluate(proxy, dict(exit_samples=samples, front_key='front')), (UNKNOWN, []))

    @patch('app.fixed_exit.local_ipv4', return_value='23.238.2.198')
    def test_local_front_is_not_a_backend_exit(self, route):
        local = route.return_value
        history = ExitHistory(self.cfg)
        record = dict(exit_samples=[[local] * 3] * 2, front_key='front')
        self.assertEqual(history.evaluate(self.node, record), (UNKNOWN, []))
        self.assertEqual(self.verify(record['exit_samples'])['exit_ip'], local)
        self.assertEqual(self.verify([['1.1.1.1'] * 3] * 2)['exit_rejection'], UNKNOWN)

    @patch('app.purity.local_ipv4', return_value='23.238.2.198')
    def test_trace_local_falls_back_without_local_country(self, route):
        checker = MihomoChecker(Config(data=dict(DEFAULTS), path=self.cfg.path))
        record = dict(exit_samples=[['120.75.187.71'] * 3] * 2)
        with patch.object(checker, '_select'), patch.object(checker, '_query_exit') as query:
            query.side_effect = [(route.return_value, 'US', None), ('120.75.187.71', 'JP', None)]
            self.assertEqual(checker._exit_trace(self.node, record), ('120.75.187.71', 'JP'))
            query.side_effect = [(route.return_value, 'US', None)] * 2
            self.assertEqual(checker._exit_trace(self.node, record), (None, None))

    def test_sites_follow_ip_across_restart_rotation_and_skipped_check(self):
        checker = MagicMock(exit_policy='subnet')
        query = checker._score_session.return_value.__enter__.return_value.get
        responses = dict.fromkeys(SITES, '1.1.1.1')
        query.side_effect = lambda url: SimpleNamespace(status_code=200, text=responses[url])
        key = dedup_key(self.node)
        for address in ('1.1.1.1', '1.1.1.2'):
            responses[SITES[0]] = address
            samples = sample_exit(checker, self.node)
            record = dict(connected=True, exit_samples=samples, exit_ip_sites=checker.exit_ip_sites,
                          cf_measured=False, cf_exit_ip=address)
            ExitHistory(self.cfg).verify([self.node], {key: record})
        ExitHistory(self.cfg).verify([self.node], {key: {'exit_history_skipped': True}})
        row, = ExitHistory(self.cfg).page('', 1, 20)['items']
        self.assertEqual(row['ip_sites'], {'1.1.1.1': list(SITES), '1.1.1.2': [SITES[0]]})

    def test_ipv6_and_trace_sites_are_associated_with_actual_response(self):
        checker = MihomoChecker(Config(dict(DEFAULTS), self.cfg.path))
        first, second = '2606:4700::1', '2606:4700::2'
        record = dict(connected=True, exit_samples=[[first, second]] * 2)
        with patch.object(checker, '_select'), patch.object(checker, '_query_exit') as query:
            query.side_effect = [(first, None, '缺少地区'), (second, 'JP', None)]
            checker._exit_trace(self.node, record)
        ExitHistory(self.cfg).verify([self.node], {dedup_key(self.node): record})
        row, = ExitHistory(self.cfg).page('', 1, 20)['items']
        self.assertEqual(row['ip_sites'], {first: ['https://www.cloudflare.com/cdn-cgi/trace'],
                                           second: ['https://api.ip.sb/geoip']})

    def test_dynamic_page_legacy_and_clear(self):
        history = ExitHistory(self.cfg)
        identity = history.identity(self.node)
        history.entries = {identity: 'changed', 'fixed': '1.1.1.1'}
        self.assertEqual(history.page('', 1, 20)['total'], 1)
        history.verify([self.node], {dedup_key(self.node): {'connected': True}})
        row, = ExitHistory(self.cfg).page('EXAMPLE', 1, 20)['items']
        self.assertEqual((row['name'], row['marked'], row['ips']), ('first', '', []))
        self.assertEqual(history.clear_dynamic('fixed'), 0)
        self.assertEqual(history.clear_dynamic(identity), 1)
        self.verify([['1.1.1.1', '8.8.8.8']])
        history = ExitHistory(self.cfg)
        self.assertEqual(history.page('8.8.8.8', 1, 20)['total'], 1)
        self.assertEqual(history.clear_dynamic(), 1)
        self.assertEqual(ExitHistory(self.cfg).entries, {'fixed': '1.1.1.1'})

    def test_first_round_conflict_never_retries(self):
        checker = MagicMock()
        response = checker._score_session.return_value.__enter__.return_value.get
        response.side_effect = lambda url: SimpleNamespace(status_code=200, text='8.8.8.8' if 'amazonaws' in url else '1.1.1.1')
        self.assertEqual(self.verify(sample_exit(checker, self.node))['exit_rejection'], DYNAMIC)
        self.assertEqual(response.call_count, 3)
        self.assertTrue(ExitHistory(self.cfg).known_dynamic(dict(self.node, name='renamed')))

    def test_next_batch_overlaps_exit_and_keeps_samples_separate(self):
        config = Config(data=dict(DEFAULTS, connectivity_batch_size=1), path=self.cfg.path)
        checker = MihomoChecker(config)
        checker.exit_history = ExitHistory(config)
        first = dict(self.node, type='ss')
        second = dict(first, name='second', port=444)
        checker.exit_history.entries[ExitHistory.identity(second)] = 'changed'
        worker = MagicMock()
        worker.proc.poll.return_value = None
        sampling = threading.Event()
        ready = threading.Event()

        def connect(batch, start=0):
            if start:
                self.assertTrue(sampling.wait(3))
            name = batch[0]['name']
            worker.connection_samples = {name: {'connectivity_successes': 3 - start}}
            if start:
                ready.set()
            return {name: 10 + start}

        def sample(worker, proxy):
            sampling.set()
            self.assertTrue(ready.wait(3))
            return [['1.1.1.1'] * 3] * 2

        worker.connection_batch.side_effect = connect
        with patch('app.purity.MihomoChecker', return_value=worker), patch.object(checker, '_score_connected'), \
                patch('app.purity.sample_exit', side_effect=sample) as probe:
            results = checker._check_shard([first, second], 0)
        probe.assert_called_once_with(worker, first)
        self.assertEqual(results[dedup_key(first)]['connectivity_successes'], 3)
        self.assertEqual(results[dedup_key(second)]['connectivity_successes'], 2)
        self.assertTrue(results[dedup_key(second)]['exit_history_skipped'])

    def test_highest_success_then_lowest_delay_per_protocol(self):
        nodes = [dict(self.node, name=str(port), port=port) for port in range(1, 5)]
        nodes[-1]['type'] = 'ss'
        records = {dedup_key(node): dict(exit_ip='1.1.1.1', connectivity_attempts=3,
                   connectivity_successes=successes, delay_ms=delay)
                   for node, (successes, delay) in zip(nodes, [(2, 5), (3, 30), (3, 20), (3, 10)])}
        rejected = []
        self.assertEqual(best_per_exit(nodes, records, rejected), nodes[2:])
        self.assertEqual(len(rejected), 2)
        self.assertIn('保留 3', rejected[0])

    async def test_notification_breakdown_and_byte_limit(self):
        report = {'rejections': {DYNAMIC: ['node'], UNKNOWN: []}}
        for message in (success_text(report), failure_text('guard', 'failed', report)):
            self.assertIn('本轮出口变化：1 · 例 node', message)
        with patch('app.notify.make_client') as client:
            post = AsyncMock(return_value=SimpleNamespace(status_code=200, json=lambda: {'errcode': 0}))
            client.return_value.__aenter__.return_value.post = post
            content = success_text(report) + '节点' * 1000
            self.assertTrue(await send_wechat('mock', content))
            chunks = [call.kwargs['json']['text']['content'] for call in post.await_args_list]
            self.assertEqual(''.join(chunks), content)
            self.assertTrue(all(len(chunk.encode()) <= 2048 for chunk in chunks))
