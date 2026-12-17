import base64
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import web
from app.config import Config
from app.pipeline import ServiceState


class FollowImageTests(unittest.TestCase):
    def test_image_lifecycle(self):
        image = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII='
        with tempfile.TemporaryDirectory() as folder:
            cfg = Config(data={'subscriptions': []}, path=Path(folder) / 'config.json')
            state = ServiceState(next_run='2030-01-01 12:00:00')
            with patch.multiple(web, CFG=cfg, STATE=state, _admin_password='preview'), patch.object(web, '_start_run') as start:
                client = TestClient(web.app, headers={'X-Requested-With': 'XMLHttpRequest'})
                self.addCleanup(client.close)
                client.auth = (web.ADMIN_USER, 'preview')
                client.get('/api/config').raise_for_status()
                url = 'https://example.invalid/sub'
                client.post('/api/subscriptions', json={'url': url, 'follow_image': image}).raise_for_status()
                source = client.get('/api/config?summary=true').json()['subscriptions'][0]
                self.assertNotIn('follow_image', source)
                self.assertTrue(source['follow_version'])
                path = '/api/subscriptions/' + source['id']
                self.assertEqual(client.get(path + '/follow-image').content, base64.b64decode(image.split(',')[1]))
                self.assertEqual(client.patch(path, json={'follow_image': 'https://example.invalid'}).status_code, 400)
                self.assertEqual(Config.load(cfg.path).subscriptions[0]['follow_image'], image)
                self.assertFalse(client.patch(path, json={'follow_image': ''}).json()['run_started'])
                self.assertEqual(client.get(path + '/follow-image').status_code, 404)
                self.assertEqual(Config.load(cfg.path).subscriptions[0]['url'], url)
                self.assertEqual(state.next_run, '2030-01-01 12:00:00')
                start.assert_not_called()
