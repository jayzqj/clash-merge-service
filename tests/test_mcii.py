import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import mcii, web
from app.config import Config
from app.pipeline import ServiceState


class MciiTests(unittest.TestCase):
    def test_sync_preview_and_lookup(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = Config(path=Path(folder) / 'config.json')
            first = 'https://proxy.mcii.cc/sub/first'
            second = 'https://proxy.mcii.cc/sub/second'
            cfg.data['subscriptions'] = [dict(id='a', name='甲', url=first + '?format=clash'),
                                         dict(id='b', name='乙', url=second)]
            with patch.multiple(web, CFG=cfg, STATE=ServiceState(), _admin_password='test'):
                client = TestClient(web.app, headers={'X-Requested-With': 'XMLHttpRequest'})
                self.addCleanup(client.close)
                self.assertEqual(client.get('/api/mcii/key').status_code, 401)
                self.assertEqual(client.get('/api/mcii/check/7').status_code, 401)
                client.auth = (web.ADMIN_USER, 'test')
                key = client.get('/api/mcii/key').json()['key']
                client.auth = None
                client.headers['Authorization'] = 'Bearer ' + key
                items = [dict(fingerprint=mcii.fingerprint(url), follows=[dict(source_id=7, name='同名')]) for url in (first, second)]
                self.assertEqual(client.post('/api/mcii/sync', json=items).json()['matched'], 2)
                self.assertNotIn('first', (Path(folder) / 'mcii.json').read_text())
                self.assertEqual(client.get('/api/mcii/check/7').json()['owners'], ['甲', '乙'])
                client.auth = (web.ADMIN_USER, 'test')
                result = client.post('/api/mcii/preview', json={'urls': [first], 'exclude': 'a'}).json()
                self.assertEqual(result['items'][0]['follows'][0]['owners'], ['乙'])
                items[1]['follows'][0]['source_id'] = 8
                client.auth = None
                client.post('/api/mcii/sync', json=items[1:]).raise_for_status()
                self.assertEqual(client.get('/api/mcii/check/7').json()['owners'], ['甲'])
                client.auth = (web.ADMIN_USER, 'test')
                rows = client.get('/api/config?summary=true').json()['subscriptions']
                self.assertEqual(rows[0]['mcii']['follows'][0]['owners'], [])
                result = client.post('/api/mcii/preview', json={'urls': [first, first + '?format=x']}).json()
                self.assertIn('本次第 2 条', result['items'][0]['follows'][0]['owners'])
