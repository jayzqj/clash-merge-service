import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
from fastapi.testclient import TestClient

from app import mcii, web
from app.config import Config
from app.mcii_manager import Manager, matches_nodes
from app.mcii_nodes import ReviewError, allocate, collect, select
from app.mcii_remote import LoggedOut, Remote, digest, selection
from app.pipeline import ServiceState
from app.schedule import now_cst


def item(number, address=None, latency=10):
    return dict(id=number, name=str(number), exit_ip=address if address is not None else f'192.0.2.{number}',
                status='healthy', latency_ms=latency, last_checked_at='2026-12-01T12:00:00Z',
                sources=[dict(id=4, max_users=2), dict(id=3, max_users=0, name='free')])


def combo():
    return dict(id=11, name='原组合', url='/sub/sample', nodes=[dict(node_id=8, source_id=3)],
                follow_source_ids=[5], source_ids=[], rule_profile_id=2)


class AllocationTests(unittest.TestCase):
    def test_derived_sources_and_known_alternatives(self):
        node = item(8)
        node['sources'].append(dict(id=6, max_users=0, min_level=1))
        rows, _ = collect('US', [node], {})
        choices = {node['exit_ip']: dict(node_id=8, source_id=3)}
        actual = dict(combo(), source_ids=[3], follow_source_ids=[])
        self.assertTrue(matches_nodes(actual, choices, rows, 0))
        actual.update(nodes=[dict(node_id=8, source_id=6)], source_ids=[6])
        self.assertTrue(matches_nodes(actual, choices, rows, 1))
        self.assertFalse(matches_nodes(actual, choices, rows, 0))
        self.assertFalse(matches_nodes(dict(actual, source_ids=[6, 7]), choices, rows, 1))
        self.assertFalse(matches_nodes(dict(actual, follow_source_ids=[6]), choices, rows, 1))
        self.assertFalse(matches_nodes(dict(actual, nodes=[dict(node_id=9, source_id=6)]), choices, rows, 1))
        self.assertFalse(matches_nodes(dict(actual, nodes=[dict(node_id=8, source_id=4)], source_ids=[4]), choices, rows, 1))

    def test_allocate_restricted_nodes_first(self):
        nodes = [item(1), item(2)]
        nodes[0]['sources'].insert(0, dict(id=8, max_users=0, min_level=2))
        nodes[1]['sources'][1]['min_level'] = 1
        rows, _ = collect('US', nodes, {})
        groups = allocate(list(rows.values()), {'high': 1, 'low': 1}, {}, 2, False, {'high': 1, 'low': 0})
        self.assertEqual(groups['high'][0]['id'], 2)
        self.assertEqual(groups['low'][0]['sources'][0]['id'], 3)

    def test_filter_before_dedup(self):
        invalid = [dict(item(1), sources=[dict(id=1, max_users=value)]) for value in ('0', None, False)]
        rows, missing = collect('US', invalid + [item(2, ' '), item(3), dict(item(4), status='unhealthy')], {})
        self.assertEqual((len(rows), missing), (1, 1))
        rows, _ = collect('US', [item(5, '192.0.2.3', 1)], rows)
        self.assertEqual(rows['192.0.2.3']['id'], 5)
        self.assertEqual(len(rows['192.0.2.3']['sources']), 1)

    def test_all_eligible_nodes(self):
        rows, _ = collect('US', [item(index) for index in range(1, 12)], {})
        rows, _ = collect('HK', [item(index) for index in range(12, 22)], rows)
        selected = select(rows, {'192.0.2.11': 'keep', '192.0.2.1': 'exclude'})
        self.assertEqual([node['country'] for node in selected], ['US'] * 10 + ['HK'] * 10)
        self.assertEqual(selected[0]['id'], 11)
        self.assertNotIn(1, [node['id'] for node in selected])
        self.assertEqual(len(select(rows, dict.fromkeys(rows, 'keep'))), 21)

    def test_downsize(self):
        nodes = [item(index) for index in range(1, 4)]
        owners = {node['exit_ip']: str(min(2, node['id'])) for node in nodes}
        allocation = allocate(nodes, {'1': 3, '2': 3}, owners, 3, True)
        self.assertEqual(list(allocation), ['2'])
        with self.assertRaisesRegex(ReviewError, '还缺 201 个名额'):
            allocate(nodes, {'1': 200}, owners, 401, False)


class ManagerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.cfg = Config(path=Path(folder.name) / 'config.json')
        self.cfg.data['subscriptions'] = []
        self.manager = Manager(self.cfg)
        self.remote = AsyncMock()
        self.remote.identity.return_value = dict(id='1', name='甲', limit=200, slots=1)
        self.items = {'11': combo()}
        self.remote.subscriptions.return_value = self.items
        self.enterContext(patch.object(self.manager, 'client', return_value=self.remote))
        self.manager.accounts['1'] = dict(id='1', name='甲', valid=True, items=[], slots=1, limit=200)
        self.manager.state['visible_countries'] = ['US']
        self.remote.page.return_value = ([item(1)], True)

    async def test_options_and_visibility_override_old_settings(self):
        self.manager.state.pop('visible_countries')
        self.manager.state['settings'].update(countries=['US'], targets={'US': 1})
        countries = [dict(code=code, name=name) for code, name in [('US', '美国'), ('DE', '德国')]]
        self.remote.request.return_value = {'countries': countries, 'types': ['ss', 'vless', 'ss']}
        await self.manager.action('countries', {})
        view = self.manager.view()
        self.assertEqual(view['visible_countries'], ['CN','US','JP','KR','SG','HK','TW'])
        self.assertEqual(view['protocols'], ['ss', 'vless'])
        self.assertEqual(view['countries'], countries)
        self.assertEqual(view['nodes'], [])
        await self.manager.action('visibility', {'countries': ['DE']})
        restored = Manager(self.cfg).view()
        self.assertEqual(restored['visible_countries'], ['DE'])
        self.assertNotIn('countries', restored['settings'])
        self.assertNotIn('targets', restored['settings'])
        self.assertEqual(restored['jobs'], [])
        with self.assertRaises(ReviewError):
            await self.manager.action('visibility', {'countries': ['ZZ']})
        self.remote.request.return_value = {'countries': [], 'types': []}
        with self.assertRaises(ReviewError):
            await self.manager.refresh_options()
        self.assertEqual(self.manager.view()['countries'], countries)

    async def test_level_preview_and_required_nodes(self):
        self.items.clear()
        restricted = item(2)
        restricted['sources'][1]['min_level'] = 2
        self.remote.page.return_value = ([item(1), restricted], True)
        job = self.manager.enqueue('both', ['US'])
        await self.manager.run(job)
        self.assertEqual((job['preview']['count'], job['preview']['total']), (1, 2))
        self.assertIn('跳过 1', job['warnings'][0])
        self.manager.state['rules'][restricted['exit_ip']] = 'keep'
        with self.assertRaisesRegex(ReviewError, '强制保留'):
            self.manager.preview()
        self.remote.request.assert_not_called()

    async def test_scope_and_capacity(self):
        self.manager.state['settings'].update(countries=['JP'], targets={'US': 1})
        self.manager.state['snapshots']['JP'] = dict(time='old', rows=collect('JP', [item(6)], {})[0])
        self.remote.page.side_effect = [([item(1)], False), ([item(1), item(2)], True)]
        await self.manager.action('start', {'mode': 'sync'})
        job = self.manager.jobs[0]
        self.assertEqual(list(job['pages']), ['US'])
        await self.manager.run(job)
        self.assertEqual(self.manager.view()['fetched'], {'US': 3})
        self.assertTrue(self.manager.view()['last_sync'])
        self.assertEqual(self.manager.view()['snapshots']['US'], job['progress']['US']['completed_at'])
        self.assertEqual(len(self.manager.view()['nodes']), 2)
        self.assertEqual(self.manager.preview()['count'], 2)
        self.manager.accounts['1']['limit'] = 1
        with self.assertRaisesRegex(ReviewError, '还缺 1 个名额'):
            self.manager.preview()
        self.assertEqual(len(self.manager.view()['nodes']), 2)
        self.remote.request.assert_not_called()
        await self.manager.action('visibility', {'countries': []})
        with self.assertRaises(ReviewError):
            await self.manager.action('start', {'mode': 'generate'})
        self.assertEqual(self.manager.view()['nodes'], [])
        self.assertIn('JP', self.manager.state['snapshots'])

    async def test_existing_account_uses_effective_limit_and_email(self):
        remote = Remote('example')
        profile = dict(user=dict(id=1, email='user@example.org', display_name='昵称', node_limit=100),
                       limits=dict(nodes=350, subscriptions=2), usage=dict(nodes=9))
        with patch.object(remote, 'request', return_value=profile), patch.object(self.manager, 'client', return_value=remote):
            await self.manager.refresh_profile('1')
            account = self.manager.view()['accounts'][0]
            self.assertEqual(account['name'], 'user@example.org')
            self.assertEqual((account['used'], account['limit'], account['capacity']), (9, 350, 341))
            profile['user']['email'] = ''
            self.assertEqual((await remote.identity())['name'], '未绑定邮箱')

    async def test_pause_restart_and_retry(self):
        self.remote.page.side_effect = [([item(1)], False), LoggedOut()]
        job = self.manager.enqueue('sync', ['US'])
        await self.manager.run(job)
        restored = Manager(self.cfg)
        self.assertEqual(restored.jobs[0]['status'], 'paused')
        self.assertEqual(restored.jobs[0]['progress']['US']['page'], 2)
        restored.accounts['1']['valid'] = True
        await restored.action('resume', {'id': job['id']})
        self.remote.page.side_effect = [([item(2)], True)]
        with patch.object(restored, 'client', return_value=self.remote):
            await restored.run(restored.jobs[0])
        self.remote.page.assert_awaited_with(2, countries='US', status='healthy')
        self.assertEqual(len(restored.view()['nodes']), 2)
        self.assertEqual(restored.view()['fetched']['US'], 2)

    async def test_failure_uses_last_snapshot(self):
        self.items.clear()
        await self.manager.run(self.manager.enqueue('sync', ['US']))
        self.remote.page.side_effect = ReviewError('断线')
        job = self.manager.enqueue('both', ['US'])
        await self.manager.run(job)
        self.assertIn('US', job['history'])
        self.assertEqual(job['status'], 'review')
        self.manager.state['visible_countries'] = ['JP']
        job = self.manager.enqueue('both', ['JP'])
        await self.manager.run(job)
        self.assertEqual(job['status'], 'failed')
        self.remote.request.assert_not_awaited()

    async def test_idle_worker_picks_up_invalid_session(self):
        self.manager.accounts['2'] = dict(self.manager.accounts['1'], id='2')
        invalid = AsyncMock()
        invalid.page.side_effect = LoggedOut()
        with patch.object(self.manager, 'client', side_effect=lambda account: invalid if account['id'] == '1' else self.remote):
            job = self.manager.enqueue('sync', ['US'])
            await self.manager.run(job)
        self.assertEqual(job['status'], 'finished')
        self.assertEqual(job['progress']['US']['account'], '2')
        self.assertFalse(self.manager.accounts['1']['valid'])

    async def test_takeover_review_publish_and_repair(self):
        async def write(path, method, body):
            self.items['11'].update(body)

        self.remote.request.side_effect = write
        await self.manager.action('takeover', dict(id='1', remote='11'))
        self.assertEqual(self.manager.state['backups']['1'][0]['body']['follow_source_ids'], [5])
        job = self.manager.enqueue('both', ['US'])
        await self.manager.run(job)
        self.assertEqual(job['status'], 'review')
        stale = job['preview']['confirm']
        self.manager.state['snapshots']['US']['rows']['192.0.2.1']['sources'][0]['id'] = 9
        with self.assertRaises(ReviewError):
            await self.manager.action('confirm', dict(id=job['id'], confirm=stale))
        self.remote.request.assert_not_awaited()
        await self.manager.action('confirm', dict(id=job['id'], confirm=job['preview']['confirm']))
        with patch.object(web, '_changed_response') as trigger:
            await self.manager.run(job)
            self.assertEqual(job['status'], 'finished', job)
            self.assertEqual(self.items['11']['follow_source_ids'], [])
            self.assertEqual(self.cfg.subscriptions[0]['url'], mcii.ORIGIN + 'sub/sample')
            self.items['11']['url'] = '/sub/new'
            await self.manager.run(self.manager.enqueue('both', ['US'], True))
            self.assertEqual(self.cfg.subscriptions[0]['url'], mcii.ORIGIN + 'sub/new')
            self.manager.local(self.manager.accounts['1'])
            self.assertFalse(self.cfg.subscriptions[0]['enabled'])
            await self.manager.run(self.manager.enqueue('both', ['US'], True))
            self.assertTrue(self.cfg.subscriptions[0]['enabled'])
            trigger.assert_not_called()
        self.assertEqual(self.remote.request.await_count, 2)
        self.assertNotIn('/sub/', self.manager.path.read_text(encoding='utf-8'))

    async def test_manage_all_cleanup_and_progress(self):
        account = self.manager.accounts['1']
        self.items['11'].update(follow_source_ids=[])
        self.items['12'] = dict(combo(), id=12, url='/sub/old')
        account.update(remote='11', updated='today', last=digest(selection(self.items['11'])),
                       items=self.manager.summaries(self.items))
        self.manager.local(account, mcii.ORIGIN + 'sub/sample')
        self.cfg.subscriptions.extend([dict(id='old', url=mcii.ORIGIN + 'sub/old?format=clash'),
                                       dict(id='other', url='https://example.org/unrelated')])
        await self.manager.action('manage-all', {})
        job = self.manager.jobs[0]

        async def delete(path, method):
            self.assertEqual(job['current'], '1')
            self.assertEqual((path, method), ('subscriptions/12', 'DELETE'))
            self.items.pop('12')

        self.remote.request.side_effect = delete
        await self.manager.run(job)
        self.assertEqual(job['status'], 'finished', job)
        self.assertNotIn('current', job)
        self.assertEqual(job['batch'], ['1'])
        self.assertEqual([row['id'] for row in self.cfg.subscriptions], [account['local'], 'other'])
        self.assertEqual(self.manager.state['backups']['1'][0]['remote'], '12')
        self.assertEqual(len(account['items']), 1)

    async def test_manage_all_takeover_and_protect_unsaved(self):
        account = self.manager.accounts['1']
        account.update(items=self.manager.summaries(self.items))
        job = self.manager.enqueue('manage-all', [])
        await self.manager.run(job)
        self.assertEqual(account['remote'], '11')
        self.assertTrue(self.manager.state['backups']['1'][0]['first'])
        self.items['12'] = dict(combo(), id=12, url='/sub/old')
        account.update(items=self.manager.summaries(self.items), updated='today')
        job = self.manager.enqueue('manage-all', [])
        await self.manager.run(job)
        self.assertIn('1', job['failed'])
        self.remote.request.assert_not_awaited()

    async def test_write_throttle_does_not_block_queue(self):
        message = '节点更换过于频繁：今日已新增 200 个节点，本次新增 28 个，每日上限 200 个，请明天再试或保留更多原有节点'
        with patch.object(httpx.AsyncClient, 'request', return_value=httpx.Response(429, json={'error': message})):
            with self.assertRaisesRegex(ReviewError, '今日已新增 200.*本次新增 28'):
                await Remote('sample').request('subscriptions/11', 'PUT', {})
        response = httpx.Response(429, headers={'Retry-After': '3600'})
        with patch.object(httpx.AsyncClient, 'request', return_value=response) as request:
            with self.assertRaisesRegex(ReviewError, '429.*3600'):
                await Remote('sample').request('subscriptions/11', 'PUT', {})
            request.assert_awaited_once()

    async def test_recover_verified_project_link_without_rewriting_nodes(self):
        self.items['11'].update(name='MCII · 自动订阅', follow_source_ids=[])
        self.manager.accounts['1'].update(remote='11', items=self.manager.summaries(self.items))
        self.remote.identity.return_value['level'] = 0
        previous = self.manager.enqueue('generate', [])
        previous.update(status='failed', plan={'1': dict(remote='11', choices={
            '192.0.2.8': dict(node_id=8, source_id=3)})})
        job = self.manager.enqueue('manage-all', [])
        await self.manager.run(job)
        self.assertEqual(job['status'], 'finished', job)
        self.assertEqual(self.cfg.subscriptions[0]['url'], mcii.ORIGIN + 'sub/sample')
        self.remote.request.assert_not_awaited()

    async def test_migration_is_independent(self):
        encrypted = mcii.cipher(self.cfg).encrypt(b'example-session').decode()
        self.manager.accounts.clear()
        self.manager.state['migration']['pending'] = [encrypted, encrypted]
        self.remote.identity.side_effect = [ReviewError('超时'), self.remote.identity.return_value]
        await self.manager.migrate()
        self.assertEqual(self.manager.view()['migration']['pending'], 1)
        self.remote.identity.side_effect = None
        await self.manager.migrate()
        self.assertEqual(self.manager.view()['migration']['duplicate'], 1)
        self.assertNotIn(encrypted, json.dumps(self.manager.view()))
        self.assertNotIn('example-session', self.manager.path.read_text())
        self.assertNotIn('remote', self.manager.accounts['1'])
        self.assertFalse(self.cfg.subscriptions)

    async def test_import_confirm_and_identity(self):
        with patch('app.mcii_manager.Remote', return_value=self.remote):
            body = dict(cookies='nodepool_session=example\nbad')
            preview = await self.manager.action('import', body)
            self.assertNotIn('session', self.manager.accounts['1'])
            result = await self.manager.action('import', dict(body, confirm=preview['confirm']))
            self.assertEqual(result['saved'], 1)
            saved = self.manager.accounts['1']['session']
            self.remote.identity.return_value = dict(id='2')
            result = await self.manager.action('import', dict(cookies='nodepool_session=different', id='1'))
            self.assertIn('不匹配', result['rows'][0]['action'])
            self.assertEqual(saved, self.manager.accounts['1']['session'])

    async def test_backup_failure_blocks_writes(self):
        with patch.object(self.manager, 'save', side_effect=OSError):
            with self.assertRaises(OSError):
                await self.manager.action('takeover', dict(id='1', remote='11'))
        self.assertNotIn('remote', self.manager.accounts['1'])
        self.remote.request.assert_not_awaited()

    async def test_create_and_retry_failed_only(self):
        self.items.clear()
        async def create(path, method, body):
            self.items['11'] = dict(combo(), **body)
            self.items['11']['source_ids'] = [3]
            return {'selected_count': 1}
        self.remote.request.side_effect = create
        job = self.manager.enqueue('both', ['US'], True)
        with patch.object(self.cfg, 'save', side_effect=OSError):
            await self.manager.run(job)
        self.assertIn('1', job['failed'])
        self.assertEqual(self.cfg.subscriptions, [])
        job['done']['2'] = '成功'
        job['plan']['2'] = {}
        await self.manager.action('retry', dict(id=job['id']))
        await self.manager.run(job)
        self.assertEqual(job['status'], 'finished', job)
        self.remote.request.assert_awaited_once()
        self.assertEqual(len(self.cfg.subscriptions), 1)
        self.assertEqual(job['done']['2'], '成功')

    async def test_partial_restore_and_pause(self):
        await self.manager.action('takeover', dict(id='1', remote='11'))
        backup = self.manager.state['backups']['1'][0]
        client = Remote('example')
        with patch.object(client, 'request', return_value={'items': []}), patch.object(
                client, 'page', side_effect=[([dict(id=3, enabled=True)], True), ([item(8)], True)]):
            restored = await client.restore_plan(backup)
        self.assertEqual(restored['nodes'], combo()['nodes'])
        self.assertEqual(restored['follow_source_ids'], [])
        self.assertIsNone(restored['rule_profile_id'])
        self.remote.restore_plan.return_value = restored
        self.remote.request.side_effect = lambda path, method, body: self.items['11'].update(body)
        body = dict(id='1', backup=backup['id'])
        preview = await self.manager.action('restore', body)
        self.remote.request.assert_not_awaited()
        await self.manager.action('restore', dict(body, confirm=preview['confirm']))
        self.assertTrue(self.manager.accounts['1']['paused'])
        self.assertFalse(self.manager.capacity(self.manager.accounts['1']))
        for _ in range(12):
            self.manager.backup('1', self.items['11'])
        self.assertEqual(len(self.manager.state['backups']['1']), 11)
        self.assertTrue(self.manager.state['backups']['1'][-1]['first'])

    async def test_source_email_name_on_create_and_restart(self):
        account = self.manager.accounts['1']
        account.update(email='example@example.org', remote='11')
        self.manager.local(account, mcii.ORIGIN + 'sub/sample')
        self.assertEqual(self.cfg.subscriptions[0]['name'], 'mcii-example@example.org')
        self.cfg.subscriptions[0]['name'] = 'legacy'
        self.cfg.subscriptions.append(dict(id='other', name='other', url='https://example.org/sub'))
        self.manager.save()
        Manager(self.cfg)
        sources = Config.load(self.cfg.path).subscriptions
        self.assertEqual([source['name'] for source in sources], ['mcii-example@example.org', 'other'])

    async def test_manual_disable_and_rebind(self):
        self.cfg.data['subscriptions'] = [dict(id='source', name='old', enabled=True, url=mcii.ORIGIN + 'sub/sample')]
        await self.manager.action('takeover', dict(id='1', remote='11'))
        self.enterContext(patch.object(web.app.state, 'mcii', self.manager, create=True))
        self.enterContext(patch.multiple(web, CFG=self.cfg, STATE=ServiceState()))
        with patch.object(web, '_changed_response') as trigger:
            result = await web.api_patch_subscription('source', web.SubscriptionPatch(enabled=False))
            self.assertTrue(result['saved_only'])
            self.assertFalse(self.manager.capacity(self.manager.accounts['1']))
            await self.manager.run(self.manager.enqueue('sync', ['US']))
            self.assertEqual(len(self.manager.view()['nodes']), 1)
            await self.manager.action('remove', {'id': '1'})
            self.manager.accounts['1'] = dict(id='1', name='甲', valid=True, items=[], slots=1, limit=200)
            await self.manager.action('rebind', dict(id='1', remote='11'))
            self.assertTrue(self.manager.manual(self.manager.accounts['1']))
            self.assertEqual(len(self.cfg.subscriptions), 1)
            trigger.assert_not_called()

    async def test_schedule_and_retention(self):
        now = now_cst()
        self.manager.state['visible_countries'] = []
        self.manager.state['settings'].update(enabled=True, times=[now.strftime('%H:%M')], targets={'JP': 10})
        self.manager.tick(now)
        self.assertFalse(self.manager.jobs)
        self.manager.state['visible_countries'] = ['US', 'DE']
        self.manager.state.pop('minute')
        self.manager.tick(now)
        self.assertEqual(list(self.manager.jobs.pop()['pages']), ['US', 'DE'])
        self.manager.state.pop('minute')
        self.manager.enqueue('sync', ['JP'])
        self.manager.jobs.append(dict(ended=1, status='finished'))
        self.manager.tick(now)
        self.assertEqual(len(self.manager.jobs), 2)
        self.assertEqual(self.manager.jobs[0]['status'], 'skipped')

    async def test_auth(self):
        self.enterContext(patch.object(web.app.state, 'mcii', self.manager, create=True))
        self.enterContext(patch.object(web, '_admin_password', 'test'))
        client = TestClient(web.app, headers={'X-Requested-With': 'XMLHttpRequest'})
        self.addCleanup(client.close)
        self.assertEqual(client.get('/api/mcii/manager').status_code, 401)
        client.auth = (web.ADMIN_USER, 'test')
        self.assertEqual(client.get('/api/mcii/manager').json()['accounts'][0]['id'], '1')
