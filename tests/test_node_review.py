import os
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

import yaml
from fastapi.testclient import TestClient

from app import review, web
from app.config import Config, DEFAULTS
from app.pipeline import ServiceState


class ReviewTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.cfg = Config(dict(DEFAULTS), root / 'config.json')
        snapshot = review.Review()
        labels = {}
        for index, reason in enumerate(['地区初筛', '出口验证不足', '内网地址']):
            proxy = dict(name='重复', type='socks5', server='localhost' if index == 2 else 'example.org',
                         port=8000 + index, password=f'private-{index}', **{'dialer-proxy': '旧前置'})
            snapshot.add(reason, proxy)
            labels[reason] = ['重复']
        self.snapshot = snapshot.save(self.cfg, labels)
        self.state = ServiceState(last_run={'review_id': self.snapshot, 'rejections': labels})
        stack.enter_context(patch.multiple(web, CFG=self.cfg, STATE=self.state, _admin_password='test'))
        self.client = TestClient(web.app)
        self.addCleanup(self.client.close)
        self.client.headers['X-Requested-With'] = 'XMLHttpRequest'
        self.auth = (web.ADMIN_USER, 'test')

    def create(self, ids):
        return self.client.post('/api/node-review', auth=self.auth, json={'snapshot': self.snapshot, 'ids': ids})

    def test_cross_step_selection_and_revocation(self):
        path = '/api/node-review?snapshot=' + self.snapshot
        self.assertEqual(self.client.get(path).status_code, 401)
        response = self.client.get(path, auth=self.auth)
        self.assertNotIn('private-', response.text)
        self.assertTrue(response.json()['rows'][2]['blocked'])
        for invalid in ([2], [-1], [3], []):
            self.assertEqual(self.create(invalid).status_code, 400)
        link = self.create([1, 0, 1]).json()
        url = urlsplit(link['url']).path
        self.state.last_run = {}
        self.assertEqual(self.create([1]).status_code, 409)
        response = self.client.get(url)
        self.assertEqual(response.headers['cache-control'], 'no-store')
        doc = yaml.safe_load(response.content)
        self.assertEqual([proxy['password'] for proxy in doc['proxies']], ['private-1', 'private-0'])
        self.assertNotIn('dialer-proxy', response.text)
        self.assertEqual(doc['proxy-groups'][0]['proxies'], ['重复', '重复 (2)'])
        self.assertEqual(self.client.delete('/api/node-review/' + link['id'], auth=self.auth).status_code, 200)
        self.assertEqual(self.client.get(url).status_code, 404)

    def test_expiry_and_independent_links(self):
        first, second = self.create([0]).json(), self.create([1]).json()
        path = review.directory(self.cfg) / (first['id'] + '.yaml')
        os.utime(path, (1, 1))
        self.assertEqual(self.client.get(urlsplit(first['url']).path).status_code, 404)
        self.assertFalse(path.exists())
        self.assertEqual(self.client.get(urlsplit(second['url']).path).status_code, 200)
