"""Batch imports are atomic; save-only and source inspection never start a run."""
import asyncio
import copy
import json
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import web
from app.config import Config, DEFAULTS
from app.node_links import import_source, import_sources, MAX_SOURCE_LENGTH
from app.pipeline import ServiceState, load_state


URLS = [f'https://sub.example.invalid/sub/{index}?token=fixture-{index}&flag=1'
        for index in range(5)]
NODE = {'name': '<svg/onload=alert(1)>节点', 'type': 'trojan',
        'server': 'edge.example.invalid', 'port': 443, 'password': 'fixture-secret',
        'sni': 'tls.example.invalid', 'custom-field': {'keep': True}}


class SourceImportTests(unittest.TestCase):
    def test_batch_separators_and_tokens_preserved(self):
        for separator in ('\n', '\r\n', '|', ' |\n '):
            with self.subTest(separator=repr(separator)):
                urls, counts = import_sources('\ufeff  ' + separator.join(URLS) + '\n\n ')
                self.assertEqual(urls, URLS)
                self.assertEqual(counts, {})

    def test_batch_validates_each_url_and_total_length(self):
        for invalid in ('https://example.invalid/' + 'x' * 2048,
                        'https:///missing-host', 'http://example.invalid:bad',
                        'https://[broken', 'http://example.invalid:65536'):
            with self.subTest(invalid=invalid[:40]):
                with self.assertRaisesRegex(ValueError, '第 2 个订阅地址'):
                    import_sources(URLS[0] + '\n' + invalid)
        with self.assertRaises(ValueError):
            import_sources('x' * (MAX_SOURCE_LENGTH + 1))

    def test_mixed_sources_rejected_in_both_orders(self):
        for other in ('trojan://fixture@edge.example.invalid:443#one',
                      'vmess://invalid-secret', 'not-a-url'):
            with self.subTest(other=other):
                with self.assertRaises(ValueError):
                    import_sources(URLS[0] + '\n' + other)
        with self.assertRaises(ValueError):
            import_sources('trojan://fixture@edge.example.invalid:443#one\n' + URLS[0])
        # Single-source edits must not discard remote URLs during node extraction.
        with self.assertRaisesRegex(ValueError, '批量添加'):
            import_source('\n'.join(URLS))

    def test_single_sources_and_http_proxy_links_keep_their_meaning(self):
        urls, counts = import_sources('HTTPS://sub.example.invalid/sub?token=fixture')
        self.assertEqual(urls, ['HTTPS://sub.example.invalid/sub?token=fixture'])
        self.assertEqual(counts, {})
        urls, counts = import_sources('https://u:p@edge.example.invalid:443#proxy\n'
                                     'http://u:p@edge2.example.invalid:80#proxy2')
        self.assertEqual(counts['imported_nodes'], 2)
        self.assertEqual(len(json.loads(urls[0])['proxies']), 2)
        # A URL inside a YAML scalar is a node field, not a remote subscription.
        text = ('type: trojan\nserver: edge.example.invalid\nport: 443\npassword: |\n'
                '  https://fixture.example.invalid/secret\n  continuation\n')
        urls, counts = import_sources(text)
        self.assertEqual(counts['imported_nodes'], 1)
        self.assertIn('https://fixture.example.invalid/secret', json.loads(urls[0])['proxies'][0]['password'])


class SubscriptionSourceApiTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.cfg = Config(data=copy.deepcopy(DEFAULTS), path=root / 'config.json')
        self.cfg.data.update(notify_enabled=False, subscriptions=[
            {'id': 'legacy', 'url': 'https://legacy.example.invalid/sub', 'enabled': True}])
        self.cfg.save()
        self.state = ServiceState(next_run='2030-01-01 12:00:00')
        for key, value in {'CFG': self.cfg, 'STATE': self.state,
                           '_admin_password': 'preview'}.items():
            stack.enter_context(patch.object(web, key, value))
        self.start = stack.enter_context(patch.object(web, '_start_run', return_value=True))
        self.schedule = stack.enter_context(patch.object(web, 'reschedule'))
        self.client = TestClient(web.app)
        self.addCleanup(self.client.close)
        self.client.auth = (web.ADMIN_USER, 'preview')
        self.client.headers['X-Requested-With'] = 'XMLHttpRequest'
        self.assertEqual(self.client.get('/api/config').status_code, 200)
        self.source_cookie = self.client.cookies.get(web.SUBSCRIPTION_API_COOKIE)

    def test_refresh_counts_revokes_but_never_replaces_a_publication_snapshot(self):
        source = self.cfg.subscriptions[0]
        self.cfg.data.update(fetch_direct_fallback=False, min_nodes_per_subscription=1)

        async def download():
            async with web.make_client(timeout=15, cfg=self.cfg) as client:
                return await web.fetch_subscription(source['url'], client, sub_id=source['id'],
                                                    allow_cache_fallback=True)

        def body(name):
            return {}, json.dumps({'proxies': [dict(NODE, name=name)]}).encode()

        with patch('app.fetcher.read_body', return_value=body('published')) as read:
            self.assertEqual(asyncio.run(download())[0]['name'], 'published')
            read.return_value = body('count-only')
            self.assertEqual(self.client.post('/api/subscriptions/refresh-counts').json()['updated'], 1)
            read.side_effect = web.FetchError('fetch', 'offline', kind='transient')
            self.assertEqual(asyncio.run(download())[0]['name'], 'published')
            read.side_effect = web.FetchError('fetch', 'revoked', kind='http_status', http_status=401)
            self.assertEqual(self.client.post('/api/subscriptions/refresh-counts').json()['failed'], 1)
            read.side_effect = web.FetchError('fetch', 'offline', kind='transient')
            with self.assertRaises(web.FetchError):
                asyncio.run(download())

    def test_refresh_counts_preserves_raw_total_and_schedule(self):
        self.cfg.subscriptions.append(dict(id='disabled', url=URLS[0], enabled=False))
        with patch.object(web, 'fetch_subscription', return_value=[NODE, NODE]) as fetch:
            result = self.client.post('/api/subscriptions/refresh-counts')
        self.assertEqual(result.json(), {'updated': 1, 'failed': 0})
        fetch.assert_awaited_once()
        rows = self.client.get('/api/config?summary=true').json()['subscriptions']
        self.assertEqual(rows[0]['node_count'], 2)
        self.assertNotIn('node_count', rows[1])
        self.assertEqual(load_state(self.cfg).source_count(self.cfg.subscriptions[0]), 2)
        with patch.object(web, 'fetch_subscription', side_effect=web.FetchError('fetch', 'offline')):
            self.assertEqual(self.client.post('/api/subscriptions/refresh-counts').json()['failed'], 1)
        self.assertEqual(self.state.source_count(self.cfg.subscriptions[0]), 2)
        self.cfg.subscriptions[0]['url'] = URLS[1]
        self.assertIsNone(self.state.source_count(self.cfg.subscriptions[0]))
        self.start.assert_not_called()
        self.schedule.assert_not_called()

    def test_save_batch_persists_all_and_preserves_schedule(self):
        for running in (False, True):
            self.state.running = running
            urls = [url + f'&running={running}' for url in URLS]
            response = self.client.post('/api/subscriptions', json={
                'url': '\n'.join(urls), 'name': '  家宽  ', 'run_now': False})
            self.assertEqual(response.status_code, 200, response.text)
            result = response.json()
            self.assertEqual(result['added_subscriptions'], 5)
            self.assertTrue(result['saved_only'])
            self.assertFalse(result['run_started'])
            self.assertEqual(result['next_run'], '2030-01-01 12:00:00')
            saved = Config.load(self.cfg.path).subscriptions[-5:]
            self.assertEqual([s['url'] for s in saved], urls)
            self.assertTrue(all(s['name'] == '家宽' and s['enabled'] for s in saved))
            self.assertEqual(len({s['id'] for s in saved}), 5)
            self.assertTrue(all('run_now' not in s for s in saved))
        self.assertEqual(self.state.next_run, '2030-01-01 12:00:00')
        self.assertTrue(self.state.running)
        self.start.assert_not_called()
        self.schedule.assert_not_called()

    def test_add_defaults_to_save_only_for_single_url_and_nodes(self):
        for value in (URLS[0], json.dumps({'proxies': [NODE]})):
            response = self.client.post('/api/subscriptions', json={'url': value})
            self.assertEqual(response.status_code, 200, response.text)
            self.assertTrue(response.json()['saved_only'])
            self.assertFalse(response.json()['run_started'])
            self.assertEqual(response.json()['next_run'], self.state.next_run)
        self.assertEqual(response.json()['imported_nodes'], 1)
        self.assertEqual(json.loads(Config.load(self.cfg.path).subscriptions[-1]['url'])['proxies'], [NODE])
        self.start.assert_not_called()
        self.schedule.assert_not_called()

    def test_immediate_batch_starts_only_once_when_explicitly_requested(self):
        for index in range(2):
            response = self.client.post('/api/subscriptions', json={
                'url': '|'.join(url + f'&batch={index}' for url in URLS), 'run_now': True})
            self.assertEqual(response.status_code, 200, response.text)
            self.assertTrue(response.json()['run_started'])
            self.assertNotIn('saved_only', response.json())
            self.assertEqual(self.start.call_count, index + 1)
            self.assertEqual(self.schedule.call_count, index + 1)

    def test_bad_batch_duplicate_and_capacity_are_atomic(self):
        before_data = copy.deepcopy(self.cfg.data)
        before_file = self.cfg.path.read_bytes()
        batches = [URLS[0] + '\nhttps:///bad?token=private-secret',
                   URLS[0] + '\nhttps://example.invalid/' + 'x' * 2048,
                   URLS[0] + '\n' + URLS[0],
                   URLS[0] + '\nhttps://legacy.example.invalid/sub',
                   URLS[0] + '\nvmess://invalid-secret']
        for run_now in (True, False):
            for value in batches:
                response = self.client.post('/api/subscriptions', json={'url': value, 'run_now': run_now})
                self.assertEqual(response.status_code, 400, response.text)
                self.assertNotIn('private-secret', response.text)
                self.assertNotIn('invalid-secret', response.text)
                self.assertEqual(self.cfg.data, before_data)
                self.assertEqual(self.cfg.path.read_bytes(), before_file)
        with patch.object(web, 'MAX_SUBSCRIPTIONS', 5):
            response = self.client.post('/api/subscriptions', json={'url': '\n'.join(URLS)})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.cfg.data, before_data)
        self.assertEqual(self.cfg.path.read_bytes(), before_file)
        self.start.assert_not_called()
        self.schedule.assert_not_called()

    def test_invalid_run_flag_does_not_save_or_run(self):
        before = self.cfg.path.read_bytes()
        for value in ('false', 0, None):
            response = self.client.post('/api/subscriptions', json={'url': URLS[0], 'run_now': value})
            self.assertEqual(response.status_code, 400)
            self.assertEqual(self.cfg.path.read_bytes(), before)
        self.start.assert_not_called()

    def test_save_engine_settings_and_validate_before_writing(self):
        settings = {
            'backend_keywords': [], 'dynamic_exit_ttl_days': 0,
            'source_cache_ttl_hours': 0, 'rule_cache_ttl_hours': 720,
            'exit_dedup_mode': 'entry_subnet', 'exit_dedup_max_per_exit': 10,
            'purity_keep_unscored_on_rate_limit': True, 'check_dns_enabled': False,
            'shuffle_test_order': False, 'full_scan_interval_seconds': 21600,
        }
        response = self.client.put('/api/config', json={**settings, 'run_now': False})
        self.assertEqual(response.status_code, 200, response.text)
        saved = Config.load(self.cfg.path).data
        self.assertEqual({key: saved[key] for key in settings}, settings)
        before = self.cfg.path.read_bytes()
        for invalid in ({'backend_keywords': [' ']}, {'dynamic_exit_ttl_days': 366},
                        {'source_cache_ttl_hours': False}, {'rule_cache_ttl_hours': -1},
                        {'exit_dedup_max_per_exit': 11}, {'exit_dedup_mode': 'invalid'},
                        {'check_dns_enabled': 0}, {'full_scan_interval_seconds': 1},
                        {'full_scan_interval_seconds': True}):
            response = self.client.put('/api/config', json=invalid)
            self.assertEqual(response.status_code, 400, invalid)
            self.assertEqual(self.cfg.path.read_bytes(), before)
        self.start.assert_not_called()

    def test_subscription_options_batch_patch_and_reset(self):
        response = self.client.post('/api/subscriptions', json={
            'url': '\n'.join(URLS[:2]), 'min_nodes': 5000, 'backend': True})
        self.assertEqual(response.status_code, 200, response.text)
        first, second = Config.load(self.cfg.path).subscriptions[1:]
        for source in (first, second):
            self.assertEqual(source['min_nodes'], 5000)
            self.assertIs(source['backend'], True)
        path = '/api/subscriptions/' + first['id']
        response = self.client.patch(path, json={'min_nodes': 0, 'backend': False})
        self.assertEqual(response.status_code, 200, response.text)
        self.start.assert_called_once()
        self.client.patch(path, json={'name': 'renamed'})
        saved = Config.load(self.cfg.path).subscriptions[1]
        self.assertEqual(saved['min_nodes'], 0)
        self.assertIs(saved['backend'], False)
        before = self.cfg.path.read_bytes()
        for invalid in ({'min_nodes': True}, {'min_nodes': -1}, {'min_nodes': 5001},
                        {'min_nodes': '1'}, {'backend': 0}, {'backend': 'false'}):
            self.assertEqual(self.client.patch(path, json=invalid).status_code, 400, invalid)
            self.assertEqual(self.cfg.path.read_bytes(), before)
        self.client.patch(path, json={'min_nodes': None, 'backend': None})
        reset = Config.load(self.cfg.path).subscriptions[1]
        self.assertNotIn('min_nodes', reset)
        self.assertNotIn('backend', reset)

    def test_source_is_unique_despite_name_status_or_surrounding_whitespace(self):
        self.cfg.subscriptions[0].update(name='原名称', enabled=False)
        self.cfg.save()
        before = self.cfg.path.read_bytes()
        for extra in ({}, {'name': '另一个名称'}, {'run_now': True}):
            response = self.client.post('/api/subscriptions', json={
                'url': '\ufeff https://legacy.example.invalid/sub \n', **extra})
            self.assertEqual(response.status_code, 400, response.text)
            self.assertIn('重复', response.json()['detail'])
            self.assertEqual(self.cfg.path.read_bytes(), before)
        # Names are labels: two distinct sources can use the same name.
        response = self.client.post('/api/subscriptions', json={'url': URLS[0], 'name': '原名称'})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(len(self.cfg.subscriptions), 2)
        before = self.cfg.path.read_bytes()
        response = self.client.patch('/api/subscriptions/legacy', json={
            'url': '  ' + URLS[0] + '  ', 'enabled': True, 'name': '不能保存'})
        self.assertEqual(response.status_code, 400, response.text)
        self.assertEqual(self.cfg.path.read_bytes(), before)
        self.assertFalse(self.cfg.subscriptions[0]['enabled'])
        self.start.assert_not_called()
        self.schedule.assert_not_called()

    def test_node_source_identity_ignores_json_format_and_key_order(self):
        original = json.dumps({'proxies': [NODE]}, ensure_ascii=False)
        reordered = json.dumps({'proxies': [dict(reversed(list(NODE.items())))]}, indent=2)
        self.assertEqual(self.client.post('/api/subscriptions', json={'url': original}).status_code, 200)
        before = self.cfg.path.read_bytes()
        response = self.client.post('/api/subscriptions', json={'url': reordered, 'name': '另一个名称'})
        self.assertEqual(response.status_code, 400, response.text)
        response = self.client.patch('/api/subscriptions/legacy', json={'url': reordered})
        self.assertEqual(response.status_code, 400, response.text)
        self.assertEqual(self.cfg.path.read_bytes(), before)
        response = self.client.request('DELETE', '/api/subscriptions', json={'url': reordered})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()['deleted_subscriptions'], 1)
        self.assertEqual([s['id'] for s in Config.load(self.cfg.path).subscriptions], ['legacy'])
        self.start.assert_not_called()
        self.schedule.assert_not_called()

    def test_legacy_share_link_matches_imported_nodes(self):
        link = 'trojan://fixture@edge.example.invalid:443#one'
        self.cfg.data['subscriptions'].append({'id': 'old-link', 'url': link, 'enabled': False})
        self.cfg.save()
        normalized, _ = import_source(link)
        response = self.client.post('/api/subscriptions', json={'url': normalized})
        self.assertEqual(response.status_code, 400, response.text)
        response = self.client.request('DELETE', '/api/subscriptions', json={'url': normalized})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual([s['id'] for s in Config.load(self.cfg.path).subscriptions], ['legacy'])
        self.start.assert_not_called()
        self.schedule.assert_not_called()

    def test_delete_by_source_preserves_plan_and_only_removes_matching_content(self):
        for running in (False, True):
            with self.subTest(running=running):
                self.state.running = running
                self.assertEqual(self.client.post('/api/subscriptions', json={
                    'url': URLS[0], 'name': '同名'}).status_code, 200)
                keep = copy.deepcopy(self.cfg.subscriptions[0])
                # Removing a source must also work when the stored source is disabled.
                self.cfg.subscriptions[-1]['enabled'] = False
                self.cfg.save()
                response = self.client.request('DELETE', '/api/subscriptions', json={'url': ' \n' + URLS[0] + '\n '})
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual(response.headers['cache-control'], 'no-store')
                result = response.json()
                self.assertTrue(result['ok'])
                self.assertTrue(result['saved_only'])
                self.assertFalse(result['run_started'])
                self.assertEqual(result['deleted_subscriptions'], 1)
                self.assertEqual(result['next_run'], '2030-01-01 12:00:00')
                self.assertEqual(self.state.running, running)
                self.assertEqual(Config.load(self.cfg.path).subscriptions, [keep])
                before = self.cfg.path.read_bytes()
                response = self.client.request('DELETE', '/api/subscriptions', json={'url': URLS[0]})
                self.assertEqual(response.status_code, 404)
                self.assertEqual(self.cfg.path.read_bytes(), before)
        self.start.assert_not_called()
        self.schedule.assert_not_called()

    def test_delete_rejects_missing_invalid_or_multiple_sources_atomically(self):
        before_data = copy.deepcopy(self.cfg.data)
        before_file = self.cfg.path.read_bytes()
        for body in ({}, {'url': None}, {'url': 123}, {'url': ''}, {'url': ' \n '},
                     {'url': 'vmess://private-secret'}, {'url': 'https:///bad'},
                     {'url': 'https://example.invalid/' + 'x' * 2048},
                     {'url': 'x' * (MAX_SOURCE_LENGTH + 1)},
                     {'url': 'https://legacy.example.invalid/sub\n' + URLS[0]}):
            response = self.client.request('DELETE', '/api/subscriptions', json=body)
            self.assertEqual(response.status_code, 400, response.text)
            self.assertNotIn('private-secret', response.text)
            self.assertEqual(self.cfg.data, before_data)
            self.assertEqual(self.cfg.path.read_bytes(), before_file)
        self.start.assert_not_called()
        self.schedule.assert_not_called()

    def test_add_and_delete_require_source_cookie_and_csrf_header(self):
        before = self.cfg.path.read_bytes()
        for method in ('POST', 'DELETE'):
            self.client.auth = None
            self.client.cookies.clear()
            response = self.client.request(method, '/api/subscriptions', json={'url': URLS[0]})
            self.assertEqual(response.status_code, 401, response.text)
            self.assertNotIn('www-authenticate', response.headers)
            self.client.cookies.set(web.SUBSCRIPTION_API_COOKIE, self.source_cookie)
            del self.client.headers['X-Requested-With']
            response = self.client.request(method, '/api/subscriptions', json={'url': URLS[0]})
            self.assertEqual(response.status_code, 403, response.text)
            self.client.headers['X-Requested-With'] = 'XMLHttpRequest'
        self.assertEqual(self.cfg.path.read_bytes(), before)
        self.start.assert_not_called()
        self.schedule.assert_not_called()

    def test_delete_legacy_duplicate_sources_and_delete_by_id_default_to_save_only(self):
        self.cfg.data['subscriptions'].append({
            'id': 'duplicate', 'url': ' https://legacy.example.invalid/sub ', 'enabled': False})
        self.cfg.save()
        response = self.client.request('DELETE', '/api/subscriptions', json={'url': self.cfg.subscriptions[0]['url']})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()['deleted_subscriptions'], 2)
        self.assertEqual(Config.load(self.cfg.path).subscriptions, [])
        for extra in ('', '?run_now=true'):
            self.assertEqual(self.client.post('/api/subscriptions', json={'url': URLS[0]}).status_code, 200)
            source_id = self.cfg.subscriptions[0]['id']
            response = self.client.delete('/api/subscriptions/' + source_id + extra)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()['run_started'], bool(extra))
            self.assertEqual(Config.load(self.cfg.path).subscriptions, [])
            if not extra:
                self.assertTrue(response.json()['saved_only'])
                self.start.assert_not_called()
                self.schedule.assert_not_called()
        self.start.assert_called_once()
        self.schedule.assert_called_once()

    def test_summary_previews_and_authenticated_details_preserve_full_content(self):
        nodes = json.dumps({'proxies': [NODE] * 100}, ensure_ascii=False)
        long_url = URLS[0] + '&long=' + 'x' * 300
        self.cfg.data['subscriptions'].extend([
            {'id': 'nodes', 'url': nodes, 'name': '本地配置', 'enabled': True},
            {'id': 'long-url', 'url': long_url, 'enabled': False}])
        before = copy.deepcopy(self.cfg.data)
        response = self.client.get('/api/config?summary=true')
        self.assertEqual(response.status_code, 200)
        subs = response.json()['subscriptions']
        self.assertEqual(subs[-2]['source_kind'], 'nodes')
        self.assertEqual(subs[-2]['url'], nodes[:160] + '…')
        self.assertLessEqual(len(subs[-1]['url']), 161)
        self.assertEqual(subs[-1]['source_kind'], 'subscription')
        for sub_id, content in (('nodes', nodes), ('long-url', long_url)):
            detail = self.client.get('/api/subscriptions/' + sub_id)
            self.assertEqual(detail.status_code, 200)
            self.assertEqual(detail.json()['url'], content)
            self.assertEqual(detail.headers['cache-control'], 'no-store')
        self.assertEqual(self.cfg.data, before)
        self.assertEqual(self.client.get('/api/subscriptions/missing').status_code, 404)
        self.client.auth = None
        self.assertEqual(self.client.get('/api/subscriptions/nodes').status_code, 401)
        self.start.assert_not_called()
        self.schedule.assert_not_called()


if __name__ == '__main__':
    unittest.main()
