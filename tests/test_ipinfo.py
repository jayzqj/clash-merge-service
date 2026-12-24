import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from curl_cffi import CurlOpt

from app.config import Config, DEFAULTS
from app.decision_store import source_group_for_url
from app.fixed_exit import IPINFO, IPINFO_LOOKUP, IPQUERY, SITES, ExitHistory, sample_exit
from app.merge import dedup_key
from app.purity import ExitLane, MihomoChecker


class IPinfoTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, IPINFO_TOKEN='fixture-credential'))
        self.enterContext(patch('app.fixed_exit.local_ipv4', return_value='9.9.9.9'))
        self.enterContext(patch('app.fixed_exit.local_ipv6', return_value='2606:4700::9'))
        self.enterContext(patch('app.purity.lookup_mmdb_country', return_value=None))
        cfg = Config(dict(DEFAULTS, exit_verification='optional', exit_policy='any',
                          purity_enabled=False, included_countries=[]), root / 'config.json')
        self.worker = MihomoChecker(cfg)
        self.worker.exit_history = ExitHistory(cfg)
        self.node = dict(name='HK fixture', type='ss', server='example.org', port=443)
        self.select = self.enterContext(patch.object(self.worker, '_select'))
        self.client = self.enterContext(patch('app.purity.curl_requests.Session'))
        self.get = self.client.return_value.__enter__.return_value.get
        self.replies = {}

        def query(url):
            value = self.replies.get(url, TimeoutError())
            if isinstance(value, Exception):
                raise value
            if isinstance(value, int):
                return SimpleNamespace(status_code=value)
            return SimpleNamespace(status_code=200, json=lambda: value, text=value)

        self.get.side_effect = query

    def probe(self, channel=None):
        channel = channel or self.worker
        record = {'connected': True}
        self.worker._precheck_exit(channel, self.node, record)
        self.worker._score_connected(channel, self.node, record)
        self.worker._verify_exits([self.node], {dedup_key(self.node): record})
        return record

    def test_missing_ip_uses_selected_lane_with_private_auth_and_no_direct_retry(self):
        lane = ExitLane(self.worker, 39201)
        self.replies[IPINFO] = dict(ip='2606:4700::1', country_code='jp', asn='AS13335',
                                    as_name='Test network', risk_score=8)
        record = self.probe(lane)
        self.select.assert_called_once_with(self.node['name'], lane.group)
        self.assertEqual([call.args[0] for call in self.get.call_args_list], [IPQUERY, IPINFO])
        first, backup = self.client.call_args_list
        self.assertNotIn('Authorization', first.kwargs['headers'])
        self.assertEqual(backup.kwargs['headers']['Authorization'], 'Bearer fixture-credential')
        self.assertEqual(backup.kwargs['proxy'], f'socks5h://worker:{lane.password}@127.0.0.1:{lane.port}')
        self.assertEqual(backup.kwargs['curl_options'][CurlOpt.NOPROXY], b'')
        self.assertFalse(backup.kwargs['allow_redirects'] or backup.kwargs['trust_env'])
        self.assertEqual((record['exit_ip'], record['country'], record['exit_lookup']),
                         ('2606:4700::1', 'JP', 'ipinfo'))
        self.assertEqual((record['network_source'], record['asn'], record['as_organization']),
                         ('ipinfo', 13335, 'Test network'))
        self.assertNotIn('risk_score', record['ipinfo'])
        self.assertNotIn('fixture-credential', str(record))
        self.assertEqual(source_group_for_url(record['exit_observations'][1]['site_url']), 'ipinfo')

    def test_named_lookup_does_not_create_an_exit_or_replace_ipquery_risk(self):
        ip = '8.8.8.8'
        self.replies[IPQUERY] = dict(ip=ip, risk={'risk_score': 12})
        self.replies[IPINFO_LOOKUP.format(ip=ip)] = dict(ip=ip, country_code='US', asn='AS15169')
        record = self.probe()
        self.assertEqual((record['exit_lookup'], record['country'], record['asn']), ('ipinfo', 'US', 15169))
        self.assertEqual(record['ipquery']['risk_score'], 12)
        self.assertEqual([o['site_url'] for o in record['exit_observations']], [IPQUERY])
        self.assertEqual(record['exit_site_stats'][IPINFO_LOOKUP], {'有效': 1})
        self.assertEqual(self.client.call_args.kwargs['proxy'], f'http://127.0.0.1:{self.worker.mixed_port}')
        with patch.object(self.worker, '_run_stage', return_value={dedup_key(self.node): record}), \
             patch.object(self.worker, '_verify_exits'):
            self.worker._check_all([self.node])
        self.assertEqual(self.worker.summary['exit_ipinfo_requests'], 1)
        self.assertEqual(self.worker.summary['exit_ipinfo_success'], 1)

    def test_wrong_lookup_ip_is_discarded_and_trace_can_recover(self):
        ip = '8.8.4.4'
        self.replies[IPQUERY] = dict(ip=ip)
        self.replies[IPINFO_LOOKUP.format(ip=ip)] = dict(ip='1.1.1.1', country_code='AU', asn='AS13335')
        with patch.object(self.worker, '_query_exit', return_value=(ip, 'JP', None)):
            record = self.probe()
        self.assertEqual((record['exit_lookup'], record['country'], record['observed_ips']), ('trace', 'JP', [ip]))
        self.assertNotIn('ipinfo', record)
        self.assertNotIn('asn', record)
        self.assertEqual(record['exit_site_stats'][IPINFO_LOOKUP], {'出口地址不一致': 1})

    def test_missing_credentials_and_complete_primary_skip_ipinfo_and_clear_old_result(self):
        self.replies[IPINFO] = dict(ip='8.8.4.4', country_code='US')
        sample_exit(self.worker, self.node)
        self.assertIsNotNone(self.worker.ipinfo_result)
        self.replies[IPQUERY] = dict(ip='1.1.1.1', location={'country_code': 'AU'})
        sample_exit(self.worker, self.node)
        self.assertEqual(set(self.worker.exit_site_stats), {IPQUERY})
        self.assertIsNone(self.worker.ipinfo_result)
        self.replies[IPQUERY] = 503
        self.replies[SITES[0]] = '8.8.8.8'
        with patch.dict(os.environ, IPINFO_TOKEN=''):
            sample_exit(self.worker, self.node)
        self.assertEqual(set(self.worker.exit_site_stats), {IPQUERY, *SITES[:2]})

    def test_failed_and_local_responses_fall_back_without_forwarding_credentials(self):
        self.replies[IPQUERY] = 503
        self.replies[SITES[0]] = '8.8.8.8'
        for failure in (TimeoutError(), 302, 403, 429, [], {'ip': '127.0.0.1'},
                        {'ip': '9.9.9.9'}, {'ip': '2606:4700::9'}):
            with self.subTest(failure=failure):
                self.client.reset_mock()
                self.replies[IPINFO] = failure
                samples = sample_exit(self.worker, self.node)
                self.assertIsNone(self.worker.ipinfo_result)
                self.assertIn('8.8.8.8', samples[0])
                self.assertEqual(set(self.worker.exit_site_stats), {IPQUERY, IPINFO, *SITES[:2]})
                calls = self.client.call_args_list
                self.assertEqual([i for i, c in enumerate(calls) if 'Authorization' in c.kwargs['headers']], [1])

    def test_switch_failure_sends_nothing(self):
        self.select.side_effect = OSError()
        self.assertEqual(sample_exit(self.worker, self.node), [])
        self.client.assert_not_called()

    def test_racknerd_and_strict_use_independent_sites(self):
        self.replies.update(dict.fromkeys(SITES, '1.1.1.1'))
        for mode, name in [('strict', 'JP'), ('optional', 'RackNerd')]:
            self.worker.exit_verification = mode
            sample_exit(self.worker, dict(self.node, name=name))
            self.assertEqual(set(self.worker.exit_site_stats), set(SITES))

    def test_rebound_exit_drops_ipinfo_country_and_asn(self):
        ip = '8.8.8.8'
        record = dict(connected=True, exit_samples=[[ip]], exit_ip='2606:4700::1',
                      ipinfo=dict(ip='2606:4700::1', country='JP'), country='JP',
                      exit_lookup='ipinfo', asn=13335, network_source='ipinfo')
        self.worker._verify_exits([self.node], {dedup_key(self.node): record})
        self.assertEqual(record['exit_ip'], ip)
        self.assertNotIn('country', record)
        self.assertNotIn('asn', record)
        self.assertEqual(record['exit_lookup'], 'failed')
