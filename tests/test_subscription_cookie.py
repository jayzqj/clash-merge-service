"""Fixed source cookies authorize only add/delete, independently of admin login."""
import copy
import os
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import runtime, web
from app.config import Config, DEFAULTS
from app.pipeline import ServiceState


class SubscriptionCookieTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.stack.enter_context(patch.dict(os.environ, {
            'CLASH_MERGE_DESKTOP': '0', 'CLASH_MERGE_PUBLIC_BASE': ''}))
        self.cfg = Config(data=copy.deepcopy(DEFAULTS), path=self.root / 'config.json')
        self.cfg.data.update(notify_enabled=False, subscriptions=[])
        self.cfg.save()
        self.state = ServiceState(next_run='2030-01-01 12:00:00')
        for key, value in {'CFG': self.cfg, 'STATE': self.state, '_admin_password': 'preview'}.items():
            self.stack.enter_context(patch.object(web, key, value))
        self.start = self.stack.enter_context(patch.object(web, '_start_run', return_value=True))
        self.schedule = self.stack.enter_context(patch.object(web, 'reschedule'))
        self.client = TestClient(web.app)
        self.addCleanup(self.client.close)
        self.client.headers['X-Requested-With'] = 'XMLHttpRequest'
        self.token = runtime.ensure_subscription_api_token(self.root)
        self.url = 'https://source.example.invalid/sub?token=fixture'

    def set_cookie(self, token=None):
        self.client.cookies.clear()
        self.client.cookies.set(web.SUBSCRIPTION_API_COOKIE, self.token if token is None else token)

    def test_cookie_alone_adds_and_deletes_without_admin_password_or_running(self):
        self.set_cookie()
        with patch.object(web, '_admin_password', ''):
            # Even a malformed Authorization header must not invoke HTTP Basic.
            self.client.headers['Authorization'] = 'Basic invalid-base64'
            added = self.client.post('/api/subscriptions', json={'url': self.url})
            self.assertEqual(added.status_code, 200, added.text)
            self.assertEqual(Config.load(self.cfg.path).subscriptions[0]['url'], self.url)
            duplicate = self.client.post('/api/subscriptions', json={'url': self.url, 'name': 'another'})
            self.assertEqual(duplicate.status_code, 400)
            deleted = self.client.request('DELETE', '/api/subscriptions', json={'url': self.url})
            self.assertEqual(deleted.status_code, 200, deleted.text)
            self.assertEqual(Config.load(self.cfg.path).subscriptions, [])
        for response in (added, deleted):
            self.assertTrue(response.json()['saved_only'])
            self.assertFalse(response.json()['run_started'])
            self.assertEqual(response.json()['next_run'], '2030-01-01 12:00:00')
            self.assertNotIn('www-authenticate', response.headers)
            self.assertNotIn(self.token, response.text)
        self.start.assert_not_called()
        self.schedule.assert_not_called()

    def test_missing_wrong_and_malformed_cookies_rejected_even_with_basic_auth(self):
        before = self.cfg.path.read_bytes()
        self.client.auth = (web.ADMIN_USER, 'preview')
        for value in (None, '', 'wrong', 'x' * 43, '!' * 43):
            self.client.cookies.clear()
            if value is not None:
                self.client.cookies.set(web.SUBSCRIPTION_API_COOKIE, value)
            for method in ('POST', 'DELETE'):
                response = self.client.request(method, '/api/subscriptions', json={'url': self.url})
                self.assertEqual(response.status_code, 401, response.text)
                self.assertNotIn('www-authenticate', response.headers)
                self.assertNotIn(self.token, response.text)
                self.assertNotIn('set-cookie', response.headers)
        self.assertEqual(self.cfg.path.read_bytes(), before)
        self.start.assert_not_called()

    def test_cookie_does_not_grant_admin_access(self):
        self.set_cookie()
        for method, path in (('GET', '/admin'), ('GET', '/api/config'), ('GET', '/api/status'),
                             ('GET', '/api/subscriptions/any'), ('PATCH', '/api/subscriptions/any'),
                             ('DELETE', '/api/subscriptions/any'), ('POST', '/api/run')):
            response = self.client.request(method, path, json={} if method in ('PATCH', 'POST') else None)
            self.assertEqual(response.status_code, 401, path)
            self.assertNotIn(self.token, response.text)
            self.assertNotIn('set-cookie', response.headers)
        self.start.assert_not_called()

    def test_published_subscription_token_is_not_a_source_cookie(self):
        published = runtime.ensure_subscription_token(self.root)
        self.assertNotEqual(published, self.token)
        self.set_cookie(published)
        self.assertEqual(self.client.post('/api/subscriptions', json={'url': self.url}).status_code, 401)

    def test_admin_gets_cookie_and_documentation_value_and_browser_add_still_works(self):
        self.client.auth = (web.ADMIN_USER, 'preview')
        response = self.client.get('/admin')
        self.assertEqual(response.status_code, 200)
        cookie = response.headers['set-cookie']
        for fragment in ('HttpOnly', 'SameSite=strict', 'Path=/api/subscriptions'):
            self.assertIn(fragment, cookie)
        self.assertNotIn('Secure', cookie)
        self.assertEqual(response.headers['cache-control'], 'no-store')
        self.assertNotIn(self.token, response.text)
        self.assertEqual(self.client.cookies.get(web.SUBSCRIPTION_API_COOKIE), self.token)
        # The cookie set by the authenticated page is sufficient for its add action.
        self.client.auth = None
        response = self.client.post('/api/subscriptions', json={'url': self.url})
        self.assertEqual(response.status_code, 200, response.text)
        self.client.auth = (web.ADMIN_USER, 'preview')
        response = self.client.get('/api/config?summary=true')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['subscription_api_auth'], {
            'cookie_name': web.SUBSCRIPTION_API_COOKIE, 'cookie_value': self.token})
        self.assertEqual(response.headers['cache-control'], 'no-store')
        self.assertNotIn(self.token, self.cfg.path.read_text())

    def test_https_cookie_secure_flag_and_existing_token_reused(self):
        self.client.auth = (web.ADMIN_USER, 'preview')
        with patch.dict(os.environ, {'CLASH_MERGE_PUBLIC_BASE': 'https://admin.example.invalid'}):
            response = self.client.get('/admin')
            self.assertIn('Secure', response.headers['set-cookie'])
        path = self.root / runtime.SUBSCRIPTION_API_TOKEN_FILE
        before = path.read_bytes()
        self.assertEqual(runtime.ensure_subscription_api_token(self.root), self.token)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(len(self.token), 43)
        if os.name != 'nt':
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_invalid_token_file_is_not_silently_replaced(self):
        path = self.root / runtime.SUBSCRIPTION_API_TOKEN_FILE
        path.write_text('invalid')
        with self.assertRaises(RuntimeError):
            runtime.ensure_subscription_api_token(self.root)
        self.set_cookie()
        response = self.client.post('/api/subscriptions', json={'url': self.url})
        self.assertEqual(response.status_code, 503)
        self.assertEqual(path.read_text(), 'invalid')
        self.start.assert_not_called()

    def test_cookie_requests_still_require_csrf_header(self):
        self.set_cookie()
        del self.client.headers['X-Requested-With']
        for method in ('POST', 'DELETE'):
            response = self.client.request(method, '/api/subscriptions', json={'url': self.url})
            self.assertEqual(response.status_code, 403)
        self.start.assert_not_called()

    def test_desktop_accepts_fixed_cookie_without_desktop_session_and_checks_origin(self):
        self.client.close()
        self.client = TestClient(web.app, base_url='http://127.0.0.1:18080')
        self.addCleanup(self.client.close)
        self.client.headers['X-Requested-With'] = 'XMLHttpRequest'
        self.set_cookie()
        with patch.dict(os.environ, {'CLASH_MERGE_DESKTOP': '1', 'PORT': '18080'}):
            response = self.client.post('/api/subscriptions', json={'url': self.url})
            self.assertEqual(response.status_code, 200, response.text)
            response = self.client.request('DELETE', '/api/subscriptions', json={'url': self.url},
                                           headers={'Origin': 'https://other.example.invalid'})
            self.assertEqual(response.status_code, 403)
            self.assertEqual(len(self.cfg.subscriptions), 1)
            response = self.client.request('DELETE', '/api/subscriptions', json={'url': self.url})
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(self.cfg.subscriptions, [])
        self.start.assert_not_called()


if __name__ == '__main__':
    unittest.main()
