import tempfile
import threading
import unittest
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from urllib.parse import unquote

from app.fixed_exit import (CN_SITES, IPQUERY, IPV6_SITES, SITES, TRACE_SITES, CHANGED, DYNAMIC, UNKNOWN,
                            ExitHistory, _ipquery_result, best_per_exit, entry_route_group,
                            is_cf_warp_ip, public_ipv4, sample_exit)
from app.merge import config_id, dedup_key, filter_by_country
from app.purity_history import apply_history
from app.schedule import now_cst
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

    def test_country_follows_final_address_with_or_without_initial_exit(self):
        address, other = '8.8.8.8', '2606:4700::1'
        for mode in ('strict', 'relaxed', 'optional'):
            self.cfg.data = dict(exit_verification=mode, exit_policy='fixed')
            for initial in (None, other, address):
                with self.subTest(mode=mode, initial=initial):
                    record = dict(connected=True, exit_samples=[[address] * 3] * 2,
                                  trace_ip=other, exit_lookup='ipsb', country='US')
                    if initial:
                        record['exit_ip'] = initial
                    ExitHistory(self.cfg).verify([self.node], {dedup_key(self.node): record})
                    self.assertTrue(record['fixed_exit'])
                    self.assertEqual(record['exit_ip'], address)
                    self.assertIsNone(record.get('country'))
                    self.assertIsNone(record.get('exit_lookup'))

    def test_verified_country_and_racknerd_display_are_independent(self):
        checker = MihomoChecker(Config(dict(DEFAULTS, included_countries=['JP']), self.cfg.path))
        checker.exit_history = ExitHistory(checker.cfg)
        address, display = '2606:4700::1', '8.8.8.8'
        proxy = dict(self.node, name='RackNerd US')
        record = dict(connected=True, exit_samples=[[address] * 3] * 2, display_ipv4=display,
                      country_rejected=True, exit_lookup='failed', exit_error='timeout')
        with patch('app.purity.lookup_mmdb_country', side_effect=lambda ip, dirs: {
                address: 'JP', display: 'CA'}[ip]) as lookup:
            checker._verify_exits([proxy], {dedup_key(proxy): record})
        self.assertEqual(lookup.call_count, 2)
        self.assertEqual((record['exit_ip'], record['country']), (address, 'JP'))
        self.assertEqual(record['display_country'], 'CA')
        self.assertNotIn('country_rejected', record)
        self.assertNotIn('exit_error', record)

    def test_named_strict_node_uses_same_ip_evidence_before_probing(self):
        address = '8.8.8.8'
        proxy = dict(self.node, name='US 01')
        for settings in (dict(purity_enabled=False), dict(purity_attr_mode='exit_only')):
            cfg = Config(dict(DEFAULTS, **settings), self.cfg.path)
            checker = MihomoChecker(cfg)
            checker.exit_history = ExitHistory(cfg)
            for source in ('ipquery', 'mmdb', 'trace'):
                record = dict(connected=True, exit_samples=[[address] * 3] * 2)
                if source == 'ipquery':
                    record['ipquery'] = _ipquery_result({'ip': address, 'location': {'country_code': 'JP'}})
                with self.subTest(settings=settings, source=source), patch.object(checker, '_select'), \
                        patch.object(checker, '_query_exit', return_value=(address, 'JP', None)) as query, \
                        patch('app.purity.lookup_mmdb_country', return_value='JP' if source == 'mmdb' else None) as db:
                    checker._score_connected(checker, proxy, record)
                    checker._verify_exits([proxy], {dedup_key(proxy): record})
                    self.assertEqual((record['exit_lookup'], record['country']), (source, 'JP'))
                    self.assertEqual(query.call_count, int(source == 'trace'))
                    self.assertEqual(db.call_count, int(source != 'ipquery'))

    def test_optional_mismatch_restores_only_final_ipquery_country(self):
        self.cfg.data = dict(exit_verification='optional', exit_policy='any')
        history = ExitHistory(self.cfg)
        primary, other = '8.8.8.8', '9.9.9.9'
        for index, query_ip in enumerate((primary, other)):
            proxy = dict(self.node, name='🇺🇸 US', port=443 + index)
            query = _ipquery_result({'ip': query_ip, 'location': {'country_code': 'jp'},
                                     'risk': {'risk_score': 2}})
            rec = dict(connected=True, exit_ip=primary, exit_samples=[[primary]],
                       exit_ip_sites={primary: [IPQUERY]}, trace_ip=primary, ipquery=query,
                       exit_lookup='ipquery', country='JP', purity_ip_mismatch=True,
                       purity_mismatch_ip=other, score=4, measured=True, rate_limited=True,
                       is_residential=True, asn=123)
            records = {dedup_key(proxy): rec}
            history.verify([proxy], records)
            self.assertEqual(rec['exit_ip'], primary)
            self.assertIsNone(rec.get('is_residential'))
            self.assertIsNone(rec.get('asn'))
            scored = apply_history(self.cfg, [proxy], records)
            self.assertIsNone(scored[dedup_key(proxy)]['score'])
            if query_ip == primary:
                self.assertEqual((rec['country'], rec['exit_lookup']), ('JP', 'ipquery'))
                self.assertEqual(filter_by_country([proxy], scored, {'US'})[0], [])
                self.assertEqual(filter_by_country([proxy], scored, {'JP'})[0], [proxy])
            else:
                self.assertIsNone(rec.get('country'))
                self.assertIsNone(rec.get('exit_lookup'))

    def test_optional_mismatch_keeps_matching_trace_or_ipsb_country(self):
        primary, other = '8.8.8.8', '9.9.9.9'
        cfg = Config(dict(DEFAULTS, exit_verification='optional', exit_policy='any',
                          purity_enabled=True, included_countries=['US']), self.cfg.path)
        checker = MihomoChecker(cfg)
        history = checker.exit_history = ExitHistory(cfg)
        for provider in ('trace', 'ipsb'):
            proxy = dict(self.node, name='🇺🇸 US ' + provider, port=443 if provider == 'trace' else 444)
            rec = dict(connected=True, exit_samples=[[None, primary, primary]],
                       exit_ip_sites={primary: list(SITES[:2])})
            replies = [(primary, 'JP', None)]
            if provider == 'ipsb':
                replies.insert(0, (None, None, 'timeout'))
            mismatch = dict(exit_ip=primary, purity_mismatch_ip=other, purity_ip_mismatch=True,
                            measured=False, score=None, attr_status='ip_mismatch')
            with self.subTest(provider=provider), patch.object(checker, '_select'), \
                    patch.object(checker, '_query_exit', side_effect=replies), \
                    patch.object(checker, 'check_one', return_value=mismatch):
                checker._score_connected(checker, proxy, rec)
                records = {dedup_key(proxy): rec}
                history.verify([proxy], records)
                self.assertEqual(rec['exit_ip'], primary)
                self.assertEqual(rec.get('country'), 'JP')
                self.assertEqual(rec['exit_lookup'], provider)
                self.assertIsNone(rec.get('score'))
                self.assertEqual(filter_by_country([proxy], records, {'US'})[0], [])
                self.assertEqual(filter_by_country([proxy], records, {'JP'})[0], [proxy])

    def test_relaxed_trace_split_survives_ipsb_fallback_only_with_exclusive_sites(self):
        primary, warp = '8.8.8.8', '104.28.3.4'
        cfg = Config(dict(DEFAULTS, exit_verification='relaxed', exit_policy='fixed',
                          purity_enabled=False), self.cfg.path)
        checker = MihomoChecker(cfg)
        history = checker.exit_history = ExitHistory(cfg)
        rec = dict(connected=True, exit_samples=[[primary] * 3] * 2,
                   exit_ip_sites={primary: list(SITES)})
        with patch.object(checker, '_select'), patch.object(checker, '_query_exit', side_effect=[
                (warp, 'US', None), (primary, 'JP', None)]):
            checker._score_connected(checker, self.node, rec)
        self.assertEqual((rec['trace_ip'], rec['exit_lookup']), (primary, 'ipsb'))
        self.assertEqual(rec['exit_ip_sites'][warp], [TRACE_SITES['trace']])
        for conflict in ({warp: [TRACE_SITES['trace'], IPQUERY]},
                         {warp: [TRACE_SITES['trace'], SITES[0]]},
                         {'9.9.9.9': [SITES[1]]}, {'104.28.3.5': [TRACE_SITES['trace']]}):
            probe = dict(rec, exit_ip_sites={**rec['exit_ip_sites'], **conflict})
            self.assertEqual(history.evaluate(self.node, probe)[0], DYNAMIC, conflict)
        history.verify([self.node], {dedup_key(self.node): rec})
        self.assertTrue(rec.get('fixed_exit'))
        self.assertEqual(rec['cf_warp_split_ip'], warp)
        self.assertEqual(rec['observed_ips'], [primary])
        self.assertEqual((rec['exit_ip'], rec['country']), (primary, 'JP'))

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
    def test_local_racknerd_preserves_verified_country_without_fallback_noise(self, route):
        local = route.return_value
        proxy = dict(self.node, name='tu5-racknerd')
        channel = MagicMock(exit_verification='optional')
        query = channel._score_session.return_value.__enter__.return_value.get
        query.side_effect = lambda url: SimpleNamespace(
            status_code=200, text=local if url in SITES else '1.1.1.1')
        samples = sample_exit(channel, proxy)
        self.assertEqual(query.call_count, 2 * len(SITES))
        cfg = Config(dict(DEFAULTS, exit_verification='optional', included_countries=['US']), self.cfg.path)
        checker = MihomoChecker(cfg)
        checker.exit_history = ExitHistory(cfg)
        for front, expected in [(None, 'US'), ('another-front', None)]:
            record = dict(connected=True, exit_samples=samples, exit_ip_sites=channel.exit_ip_sites,
                          exit_ip=local, trace_ip=local, exit_lookup='trace', country='US', front_key=front)
            checker._verify_exits([proxy], {dedup_key(proxy): record})
            if front:
                self.assertEqual(record.get('exit_rejection'), UNKNOWN)
                self.assertFalse(record.get('confirmed_local_front'))
            else:
                self.assertTrue(record['fixed_exit'])
                self.assertEqual(record['country'], expected)
                self.assertEqual(record['exit_ip'], local)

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
        self.assertEqual(row['server'], self.node['server'])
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
        worker._sampling_stopped.return_value = False
        worker._stage_aborted.return_value = False
        worker.exit_lanes = []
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

    def test_dynamic_exit_ttl_expires_and_recovers_fixed_exit(self):
        self.cfg.data = {'dynamic_exit_ttl_days': 7, 'exit_policy': 'fixed'}
        history = ExitHistory(self.cfg)
        identity = history.identity(self.node)
        expired_stamp = (now_cst() - timedelta(days=8)).strftime('%Y-%m-%d %H:%M:%S')
        fresh_stamp = (now_cst() - timedelta(days=3)).strftime('%Y-%m-%d %H:%M:%S')
        fresh_node = dict(self.node, name='fresh', port=444)
        fresh_id = history.identity(fresh_node)
        legacy_node = dict(self.node, name='legacy', port=445)
        legacy_id = history.identity(legacy_node)
        history.entries = {
            identity: {'status': 'changed', 'name': 'first', 'protocol': 'http',
                       'server': 'example.org', 'marked': expired_stamp, 'seen': expired_stamp,
                       'ips': ['1.1.1.1', '8.8.8.8'], 'ip_sites': {}},
            fresh_id: {'status': 'changed', 'name': 'fresh', 'protocol': 'http',
                       'server': 'example.org', 'marked': fresh_stamp, 'seen': fresh_stamp,
                       'ips': ['1.1.1.1', '8.8.8.8'], 'ip_sites': {}},
            legacy_id: 'changed',
        }
        history.save()

        reloaded = ExitHistory(self.cfg)
        self.assertFalse(reloaded.known_dynamic(self.node))
        self.assertTrue(reloaded.known_dynamic(fresh_node))
        self.assertTrue(reloaded.known_dynamic(legacy_node))
        # Expired entry is excluded from dynamic page view while unexpired & legacy remain visible.
        page_ids = {item['id'] for item in reloaded.page('', 1, 20)['items']}
        self.assertEqual(page_ids, {fresh_id, legacy_id})

        # Recovering a fixed exit promotes expired entry back to fixed_exit=True.
        rec_recovered = dict(connected=True, exit_samples=[['9.9.9.9'] * 3] * 2)
        rec_fresh = dict(connected=True, exit_samples=[['9.9.9.9'] * 3] * 2)
        reloaded.verify([self.node, fresh_node], {dedup_key(self.node): rec_recovered,
                                                  dedup_key(fresh_node): rec_fresh})
        self.assertTrue(rec_recovered.get('fixed_exit'))
        self.assertEqual(rec_recovered['exit_ip'], '9.9.9.9')
        self.assertEqual(rec_fresh.get('exit_rejection'), CHANGED)
        self.assertEqual(ExitHistory(self.cfg).entries[identity], '9.9.9.9')

        # ttl_days=0 disables auto-expiration; invalid values fall back to 7.
        self.cfg.data['dynamic_exit_ttl_days'] = 0
        no_expire = ExitHistory(self.cfg)
        no_expire.entries[identity] = {
            'status': 'changed', 'marked': expired_stamp, 'ips': ['1.1.1.1', '8.8.8.8'],
        }
        self.assertTrue(no_expire.known_dynamic(self.node))
        for bad_ttl in (-1, True, 'bad', float('nan')):
            self.cfg.data['dynamic_exit_ttl_days'] = bad_ttl
            self.assertEqual(ExitHistory(self.cfg).ttl_days, 7)

    def test_check_all_only_reprobes_expired_dynamic_nodes(self):
        cfg = Config(dict(DEFAULTS, exit_policy='fixed', dynamic_exit_ttl_days=7), self.cfg.path)
        checker = MihomoChecker(cfg)
        history = checker.exit_history = ExitHistory(cfg)
        old = dict(self.node, type='ss')
        fresh = dict(old, port=444)
        for proxy, age in ((old, 8), (fresh, 3)):
            stamp = (now_cst() - timedelta(days=age)).strftime('%Y-%m-%d %H:%M:%S')
            history.remember(history.identity(proxy), proxy, ['8.8.8.8', '9.9.9.9'], stamp, False)
        history.save()
        checker.exit_history = ExitHistory(cfg)
        record = dict(connected=True, exit_samples=[['1.1.1.1'] * 2] * 2)
        with patch.object(checker, '_run_stage', return_value={dedup_key(old): record}) as stage:
            results = checker.check_all([old, fresh])
        stage.assert_called_once_with([old])
        self.assertTrue(results[dedup_key(old)]['fixed_exit'])
        self.assertTrue(results[dedup_key(fresh)]['exit_history_skipped'])
        self.assertTrue(ExitHistory(cfg).known_dynamic(fresh))

    def test_cf_split_requires_consistent_sources_and_clears_mismatch_metadata(self):
        general, side = '8.8.8.8', '104.28.3.4'
        for mode in ('strict', 'relaxed'):
            self.cfg.data = dict(exit_policy='fixed', exit_verification=mode)
            history = ExitHistory(self.cfg)
            stable = [[general, general]] * 2
            for extra in (
                dict(exit_lookup='ipsb'), dict(exit_lookup='ipquery'),
                dict(exit_ip_sites={side: [TRACE_SITES['trace'], SITES[1]]}),
                dict(exit_samples=[[general, None], [general, general]]),
                dict(exit_samples=[[general, general, side]] * 2),
                dict(trace_ip=side),
                dict(trace_ip='104.16.1.1', exit_lookup='trace'),
                dict(trace_ip='9.9.9.9', exit_lookup='trace', purity_ip_mismatch=True,
                     purity_mismatch_ip='9.9.9.9'),
                dict(trace_ip='9.9.9.9', exit_lookup='trace', measured=True, exit_ip='9.9.9.9',
                     exit_ip_sites={'9.9.9.9': [TRACE_SITES['trace'], DEFAULTS['purity_info_url']]}),
            ):
                probe = dict(exit_samples=stable, trace_ip=side)
                probe.update(extra)
                self.assertEqual(history.evaluate(self.node, probe)[0], DYNAMIC, extra)
                self.assertNotIn('cf_warp_split_ip', probe)
            mmdb = dict(connected=True, exit_samples=stable, exit_ip=general, trace_ip=side,
                        exit_lookup='trace', country='JP', country_source='mmdb',
                        purity_ip_mismatch=True, purity_mismatch_ip='104.28.2.3',
                        exit_ip_sites={'104.28.2.3': [DEFAULTS['purity_info_url']]})
            history.verify([self.node], {dedup_key(self.node): mmdb})
            self.assertEqual((mmdb['exit_ip'], mmdb['country']), (general, 'JP'))
            self.assertTrue(mmdb['fixed_exit'])
            for mismatch in (True, False):
                rec = dict(connected=True, exit_samples=stable, exit_lookup='trace',
                           trace_ip=general if mismatch else side, exit_ip=general if mismatch else side,
                           country='JP', attr_status='disabled', is_residential=True, asn=13335)
                if mismatch:
                    rec.update(purity_ip_mismatch=True, purity_mismatch_ip=side, score=5,
                               measured=True, score_source='current', is_broadcast=False,
                               exit_ip_sites={side: [DEFAULTS['purity_info_url']]})
                history.verify([self.node], {dedup_key(self.node): rec})
                self.assertEqual(rec['exit_ip'], general)
                self.assertEqual(rec['observed_ips'], [general])
                self.assertEqual(rec['cf_warp_split_ip'], side)
                self.assertTrue(rec['fixed_exit'])
                for field in ('country', 'score', 'score_source', 'asn', 'is_broadcast', 'is_residential'):
                    self.assertIsNone(rec.get(field), field)
                self.assertNotIn(side, history.path.read_text(encoding='utf8'))

    def test_warp_split_requires_exclusive_cf_sources(self):
        warp = '104.28.1.2'
        for mode in ('strict', 'relaxed'):
            self.cfg.data = {'exit_verification': mode, 'exit_policy': 'fixed'}
            history = ExitHistory(self.cfg)
            for evidence in (
                dict(trace_ip=warp),
                dict(trace_ip=warp, exit_lookup='ipsb'),
                dict(trace_ip=warp, exit_lookup='trace', exit_ip_sites={warp: list(TRACE_SITES.values())}),
                dict(purity_ip_mismatch=True, purity_mismatch_ip=warp),
            ):
                with self.subTest(mode=mode, evidence=evidence):
                    record = dict(evidence, exit_samples=[['8.8.8.8'] * 3] * 2)
                    self.assertEqual(history.evaluate(self.node, record)[0], DYNAMIC)
                    self.assertNotIn('cf_warp_split_ip', record)

    def test_cf_warp_split_exempts_two_round_general_exit_without_polluting_score(self):
        for warp_ip in ('104.28.1.2', '104.16.0.1', '172.64.1.1', '162.158.1.1', '198.41.128.1', '2606:4700::1'):
            self.assertTrue(is_cf_warp_ip(warp_ip), warp_ip)
        for non_warp in ('1.1.1.1', '1.0.0.1', '8.8.8.8', '10.0.0.1', '', None):
            self.assertFalse(is_cf_warp_ip(non_warp), non_warp)

        self.cfg.data = {'exit_verification': 'strict', 'exit_policy': 'fixed'}
        history = ExitHistory(self.cfg)
        history.local_ip = '4.2.2.250'
        general = '8.8.4.4'
        warp = '104.28.3.4'

        # 1) Trace returns WARP IP (and _score_connected copied it into exit_ip with score/attrs):
        #    verify() must keep general exit_ip, record cf_warp_split_ip, and strip WARP score/attrs.
        rec_trace = {
            'connected': True,
            'exit_samples': [[general] * 3] * 2,
            'trace_ip': warp,
            'exit_lookup': 'trace',
            'exit_ip': warp,
            'score': 77,
            'measured': True,
            'is_residential': False,
            'country': 'US',
        }
        history.verify([self.node], {dedup_key(self.node): rec_trace})
        self.assertTrue(rec_trace.get('fixed_exit'))
        self.assertEqual(rec_trace['exit_ip'], general)
        self.assertEqual(rec_trace['cf_warp_split_ip'], warp)
        self.assertIsNone(rec_trace.get('score'))
        self.assertIsNone(rec_trace.get('is_residential'))
        self.assertIsNone(rec_trace.get('country'))

        # 2) Same-family IPPure mismatch returns WARP IP -> exempt, keep general exit.
        node2 = dict(self.node, name='second', port=444)
        rec_mismatch = {
            'connected': True,
            'exit_samples': [[general] * 3] * 2,
            'purity_ip_mismatch': True,
            'purity_mismatch_ip': '104.28.9.9',
            'exit_ip_sites': {'104.28.9.9': [DEFAULTS['purity_info_url']]},
        }
        reason, observed = history.evaluate(node2, rec_mismatch)
        self.assertIsNone(reason)
        self.assertEqual(observed, [general])
        self.assertEqual(rec_mismatch['cf_warp_split_ip'], '104.28.9.9')

        # 3) Non-WARP mismatch (1.1.1.1) and single-round samples still reject as DYNAMIC.
        self.assertEqual(history.evaluate(node2, {
            'exit_samples': [[general] * 3] * 2,
            'purity_ip_mismatch': True,
            'purity_mismatch_ip': '1.1.1.1',
        })[0], DYNAMIC)
        self.assertEqual(history.evaluate(node2, {
            'exit_samples': [[general]],
            'purity_ip_mismatch': True,
            'purity_mismatch_ip': warp,
        })[0], DYNAMIC)
        # 4) Cross-family mismatch (IPv6 WARP vs IPv4 general) still rejects as DYNAMIC.
        self.assertEqual(history.evaluate(node2, {
            'exit_samples': [[general] * 3] * 2,
            'purity_ip_mismatch': True,
            'purity_mismatch_ip': '2606:4700::1',
        })[0], DYNAMIC)

    def test_ipquery_result_parses_risk_fields_safely(self):
        parsed = _ipquery_result({
            'ip': '8.8.8.8',
            'location': {'country_code': 'us'},
            'isp': {'asn': 'AS15169', 'org': 'Google'},
            'risk': {
                'risk_score': 12.8,
                'is_datacenter': True,
                'is_proxy': False,
                'is_vpn': 'yes',
                'is_tor': False,
                'is_mobile': None,
            },
        })
        self.assertEqual(parsed['risk_score'], 12)
        self.assertIs(parsed['is_datacenter'], True)
        self.assertIs(parsed['is_proxy'], False)
        self.assertIsNone(parsed['is_vpn'])
        self.assertIs(parsed['is_tor'], False)
        self.assertIsNone(parsed['is_mobile'])

        bad_score = _ipquery_result({'ip': '8.8.8.8', 'risk': {'risk_score': True}})
        self.assertIsNone(bad_score['risk_score'])
        out_of_range = _ipquery_result({'ip': '8.8.8.8', 'risk': {'risk_score': 101}})
        self.assertIsNone(out_of_range['risk_score'])

    def test_entry_route_group_and_best_per_exit_multi_entry_modes(self):
        self.assertEqual(entry_route_group({'server': '1.2.3.4'}), 'v4:1.2.3.0/24')
        self.assertEqual(entry_route_group({'server': ' 1.2.3.99:443 '}), 'v4:1.2.3.0/24')
        self.assertEqual(entry_route_group({'server': '[2001:db8:1:abcd::5]:443'}), 'v6:2001:db8:1::/48')
        self.assertEqual(entry_route_group({'server': 'gz1.transit.example.com'}), 'dom:example.com')
        self.assertEqual(entry_route_group({'server': 'hk.edge.foo.com.cn'}), 'dom:foo.com.cn')
        self.assertEqual(entry_route_group({'server': 'uk.edge.bar.co.uk'}), 'dom:bar.co.uk')

        # 3 nodes share exit 8.8.8.8 & protocol vless:
        #   a1 & a2 share entry domain airport-a.com (delays 10ms, 15ms)
        #   b1 uses airport-b.com (delay 30ms)
        a1 = dict(self.node, name='a1', type='vless', server='gz1.airport-a.com', port=443)
        a2 = dict(self.node, name='a2', type='vless', server='gz2.airport-a.com', port=444)
        b1 = dict(self.node, name='b1', type='vless', server='hk1.airport-b.com', port=445)
        nodes = [a1, a2, b1]
        records = {
            dedup_key(a1): dict(exit_ip='8.8.8.8', connectivity_attempts=3, connectivity_successes=3, delay_ms=10),
            dedup_key(a2): dict(exit_ip='8.8.8.8', connectivity_attempts=3, connectivity_successes=3, delay_ms=15),
            dedup_key(b1): dict(exit_ip='8.8.8.8', connectivity_attempts=3, connectivity_successes=3, delay_ms=30),
        }

        # Mode entry_subnet: keeps a1 (dom:airport-a.com) and b1 (dom:airport-b.com), drops a2.
        dec_sub = {}
        rej_sub = []
        kept_sub = best_per_exit(nodes, records, rej_sub, decisions_out=dec_sub, dedup_mode='entry_subnet')
        self.assertEqual([p['name'] for p in kept_sub], ['a1', 'b1'])
        self.assertEqual(len(rej_sub), 1)
        self.assertEqual(dec_sub[config_id(a1)]['exit_group_key'], 'vless|8.8.8.8|dom:airport-a.com')
        self.assertEqual(dec_sub[config_id(a1)]['decision_role'], 'winner')
        self.assertEqual(dec_sub[config_id(a2)]['decision_role'], 'standby')
        self.assertEqual(dec_sub[config_id(b1)]['exit_group_key'], 'vless|8.8.8.8|dom:airport-b.com')
        self.assertEqual(dec_sub[config_id(b1)]['decision_role'], 'winner')

        # Mode exit_protocol + max_per_exit=2: picks a1 AND b1 (preferring distinct entry_route_group over faster a2!).
        dec_multi = {}
        rej_multi = []
        kept_multi = best_per_exit(nodes, records, rej_multi, decisions_out=dec_multi,
                                   dedup_mode='exit_protocol', max_per_exit=2)
        self.assertEqual([p['name'] for p in kept_multi], ['a1', 'b1'])
        self.assertEqual(dec_multi[config_id(a1)]['decision_role'], 'winner')
        self.assertEqual(dec_multi[config_id(b1)]['decision_role'], 'winner')
        self.assertEqual(dec_multi[config_id(b1)]['tie_break_basis'], 'entry_diversity')
        self.assertEqual(dec_multi[config_id(a2)]['decision_role'], 'standby')
        self.assertEqual(dec_multi[config_id(a2)]['winner_config_id'], config_id(a1))
        self.assertEqual([dec_multi[config_id(p)]['standby_rank'] for p in nodes], [0, 1, 0])

        # When all candidates share the same entry_route_group, max_per_exit=2 still fills from same group.
        kept_same = best_per_exit([a1, a2], records, [], dedup_mode='exit_protocol', max_per_exit=2)
        self.assertEqual([p['name'] for p in kept_same], ['a1', 'a2'])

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
