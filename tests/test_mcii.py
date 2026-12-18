import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from app import mcii, web
from app.config import Config
from app.pipeline import ServiceState


class MciiTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.cfg = Config(path=Path(folder.name) / 'config.json')
        self.first = mcii.ORIGIN + 'sub/first?format=clash'
        self.second = mcii.ORIGIN + 'sub/second'
        self.cfg.data['subscriptions'] = [dict(id='a', name='甲', url=self.first)]
        self.enterContext(patch.multiple(web, CFG=self.cfg, STATE=ServiceState(), _admin_password='test'))
        self.client = TestClient(web.app, headers={'X-Requested-With': 'XMLHttpRequest'})
        self.addCleanup(self.client.close)
        self.assertEqual(self.client.get('/api/mcii/summary').status_code, 401)
        self.client.auth = (web.ADMIN_USER, 'test')
        self.key = self.client.get('/api/mcii/key').json()['key']
        self.client.get('/api/config')
        self.client.cookies.set(web.SUBSCRIPTION_API_COOKIE, web._subscription_api_token())
        self.remote = self.enterContext(patch.object(httpx.AsyncClient, 'get'))
        self.items = [dict(url='/sub/first', follow_details=[dict(source_id=7, name='家宽')]),
                      dict(url=self.second, follow_source_ids=[7, 8])]
        self.remote.return_value = httpx.Response(200, json={'items': self.items},
                                                  request=httpx.Request('GET', mcii.ORIGIN))
        self.cookie = 'Cookie: other=ignored; nodepool_session=fake-session'

    def test_ignore_unconfigured_but_warn_on_refresh_error(self):
        rows = self.cfg.subscriptions
        key = mcii.fingerprint(self.first)
        self.assertEqual(mcii.lookup(rows, {}), ({}, 0))
        entry = {'follows': [{'source_id': 7, 'name': '家宽'}]}
        self.assertEqual(mcii.lookup(rows, {key: entry}), ({}, 0))
        entry.update(session='encrypted', error='刷新失败')
        self.assertEqual(mcii.lookup(rows, {key: entry}), ({7: ['甲']}, 1))

    def test_save_and_duplicate(self):
        self.client.patch('/api/subscriptions/a', json={'mcii_cookie': self.cookie}).raise_for_status()
        self.remote.assert_awaited_once_with(mcii.ORIGIN + 'api/v1/subscriptions',
                                             headers={'Cookie': 'nodepool_session=fake-session'})
        for path in self.cfg.path.parent.rglob('*'):
            if path.is_file():
                self.assertNotIn(b'fake-session', path.read_bytes())
        payload = dict(url=self.second, name='乙', mcii_cookie=self.cookie)
        self.assertEqual(self.client.post('/api/subscriptions', json=payload).status_code, 409)
        preview = self.client.post('/api/mcii/preview', json=dict(urls=[self.second], mcii_cookie=self.cookie)).json()
        self.assertEqual(preview['items'][0]['follows'][0]['owners'], ['甲'])
        payload['mcii_confirm'] = preview['confirmation']
        self.client.post('/api/subscriptions', json=payload).raise_for_status()
        result = self.client.post('/api/mcii/preview', json=dict(urls=[self.first], exclude='a')).json()
        self.assertEqual(result['items'][0]['follows'][0]['owners'], ['乙'])
        self.client.patch('/api/subscriptions/a', json={'name': '丙'}).raise_for_status()
        sources = self.client.get('/api/config?summary=true').json()['subscriptions']
        self.assertTrue(all(source.get('updated_at') for source in sources))
        self.assertNotIn('mcii', sources[0])
        self.client.auth = None
        self.client.headers['Authorization'] = 'Bearer ' + self.key
        summary = self.client.get('/api/mcii/summary')
        self.assertEqual(summary.json()['items'][0]['name'], '家宽')
        self.assertEqual(summary.json()['items'][0]['owners'], ['丙', '乙'])
        self.assertEqual(summary.json()['missing'], 0)
        for secret in ('first', 'session', 'cookie', 'second'):
            self.assertNotIn(secret, summary.text)
        self.assertEqual(self.client.post('/api/mcii/sync', json=[]).status_code, 404)

    def test_invalid_refresh_and_clear(self):
        path = '/api/subscriptions/a'
        self.assertEqual(self.client.patch(path, json={'mcii_cookie': 'other=x'}).status_code, 400)
        self.remote.assert_not_called()
        self.client.patch(path, json={'mcii_cookie': self.cookie}).raise_for_status()
        self.client.patch(path, json={'name': '乙'}).raise_for_status()
        self.assertEqual(self.remote.await_count, 1)
        self.remote.return_value = httpx.Response(200, json={'items': []}, request=httpx.Request('GET', mcii.ORIGIN))
        self.assertEqual(self.client.patch(path, json={'mcii_cookie': self.cookie}).status_code, 400)
        self.remote.return_value = httpx.Response(401)
        asyncio.run(mcii.refresh(self.cfg))
        view = mcii.read(self.cfg)[mcii.fingerprint(self.first)]
        self.assertTrue(view['error'])
        self.assertNotIn('session', self.client.get('/api/config?summary=true').text)
        self.assertEqual(view['follows'][0]['name'], '家宽')
        self.client.patch(path, json={'mcii_clear': True}).raise_for_status()
        self.assertNotIn('session', str(mcii.read(self.cfg)))
