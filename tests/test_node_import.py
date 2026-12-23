"""Pasted subscription formats must preserve node fields and import atomically."""
import base64
import copy
import json
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import httpx
import yaml
from fastapi.testclient import TestClient

from app import web
from app.config import Config, DEFAULTS
from app.fetcher import fetch_subscription, parse_subscription_body
from app.node_links import LinkImportError, MAX_SOURCE_LENGTH, extract_node_source, import_source, parse_link, parse_node_source
from app.pipeline import ServiceState


def sample_nodes():
    # Same shape/count as the reported input, with synthetic credentials/hosts.
    return [dict(name=f'🇺🇸 美国家宽 {i:02}', server=f'long-edge-{i}.example.invalid', port=443,
                 type='http', username=f'fixture-user-{i}', password=f'fixture-secret-{i}', tls=True)
            for i in range(1, 15)]


def sample_yaml():
    return 'proxies:\n' + ''.join('  - ' + yaml.safe_dump(n, allow_unicode=True,
        default_flow_style=True, sort_keys=False, width=1000) for n in sample_nodes())


def escaped_yaml():
    return '\n'.join('&#x20; ' + line.replace('  - ', r'  \- ') + '\\'
                     for line in sample_yaml().splitlines())


class NodeImportTests(unittest.IsolatedAsyncioTestCase):
    async def test_fourteen_nodes_across_formats(self):
        plain = sample_yaml()
        self.assertGreater(len(plain), 2048)
        formats = [plain, escaped_yaml(), '\ufeff' + plain,
                   '说明文字\n```yaml\n' + plain + '```\n结束文字',
                   json.dumps({'proxies': sample_nodes()}), json.dumps(sample_nodes()),
                   yaml.safe_dump(sample_nodes(), allow_unicode=True),
                   base64.b64encode(plain.encode()).decode(),
                   base64.b64encode(escaped_yaml().encode()).decode()]
        for index, value in enumerate(formats):
            with self.subTest(format=index):
                stored, counts = import_source(value)
                self.assertEqual(counts, {'imported_nodes': 14, 'skipped_entries': 0})
                self.assertEqual(json.loads(stored)['proxies'], sample_nodes())
                self.assertEqual(parse_subscription_body(value.encode()), sample_nodes())
                async with httpx.AsyncClient(transport=httpx.MockTransport(
                        lambda r: self.fail('Local nodes must not be fetched'))) as client:
                    self.assertEqual(await fetch_subscription(stored, client), sample_nodes())

    async def test_extract_valid_entries_and_keep_unknown_fields(self):
        good = dict(sample_nodes()[0], **{'custom-future-field': {'nested': [True, 'value']}})
        for bad in [None, 'not a link', {}, {'type': 'http'},
                    dict(good, port=True), dict(good, port=65536), dict(good, server=123),
                    dict(good, name=['wrong']), dict(good, port='invalid')]:
            with self.subTest(bad=type(bad).__name__):
                nodes, skipped = extract_node_source(json.dumps({'proxies': [bad, good]}))
                self.assertEqual(nodes, [good])
                self.assertEqual(skipped, 1)

    async def test_mixed_prose_links_and_flow_nodes(self):
        text = ('以下是节点：\n- trojan://fixture@edge.example.invalid:443#one\n'
                'vmess://invalid-secret|socks5://u:p@edge.example.invalid:1080#two\n'
                '- {name: three, type: http, server: edge.example.invalid, port: 80}\n结束')
        nodes, skipped = extract_node_source(text)
        self.assertEqual([n['name'] for n in nodes], ['one', 'two', 'three'])
        self.assertEqual(skipped, 1)

    async def test_plain_credentials_are_not_unescaped(self):
        node = dict(sample_nodes()[0], password=r'keep&#x20;&amp;\-\://\end',
                    **{'ws-opts': {'path': r'/keep\path?x=1&amp;y=2'}})
        for text in (json.dumps(node), yaml.safe_dump(node, allow_unicode=True),
                     '```yaml\n' + yaml.safe_dump(node, allow_unicode=True) + '```'):
            self.assertEqual(extract_node_source(text), ([node], 0))

    async def test_single_nodes_multiple_fences_and_base64_links(self):
        link = 'trojan://fixture@edge.example.invalid:443#one'
        self.assertEqual(extract_node_source(base64.b64encode(link.encode()).decode())[0][0]['name'], 'one')
        text = f'```text\n{link}\n```\n说明\n~~~json\n{json.dumps(sample_nodes()[0])}\n~~~'
        nodes, skipped = extract_node_source(text)
        self.assertEqual(len(nodes), 2)
        self.assertEqual(skipped, 0)
        self.assertEqual(extract_node_source(json.dumps(sample_nodes()[0])), ([sample_nodes()[0]], 0))

    async def test_empty_invalid_and_limits_do_not_leak_values(self):
        for value in ('', 'proxies: []', 'vmess://invalid-secret',
                      'proxies:\n - {password: private-secret}', '```yaml\ninvalid-secret\n```'):
            with self.subTest(value=value[:10]), self.assertRaises(ValueError) as caught:
                import_source(value)
            self.assertNotIn('secret', str(caught.exception))
        with patch('app.node_links.MAX_SOURCE_NODES', 13), self.assertRaisesRegex(ValueError, '上限'):
            import_source(sample_yaml())
        with self.assertRaises(ValueError):
            import_source('x' * (MAX_SOURCE_LENGTH + 1))

    def test_invalid_and_duplicate_security_fields(self):
        for query in ("mport=" + "9" * 5000, "mport=443&mport=444",
                      "insecure=0&insecure=1", "sni=a&peer=b", "pinSHA256=bad&pinSHA256=" + "ab" * 32):
            with self.assertRaises(LinkImportError):
                parse_link("hy2://secret@edge.invalid:443?" + query)
        for plugin in ("obfs-local;obfs=tls;obfs=http", "v2ray-plugin;tls;tls",
                       "v2ray-plugin;tls=false", "v2ray-plugin;skip-cert-verify",
                       "v2ray-plugin;mode=quic", "obfs-local;obfs=tls&plugin=obfs-local"):
            with self.assertRaises(LinkImportError):
                parse_link("ss://YWVzLTEyOC1nY206cA@edge.invalid:443/?plugin=" + plugin)

    def test_native_hopping_uses_mihomo_ports(self):
        original = {"type": "hysteria2", "server": "edge.invalid", "port-range": "1000-2000"}
        self.assertEqual(parse_node_source(json.dumps(original))[0]["ports"], "1000-2000")
        for ports in ("1-99999", "9" * 5000, "443"):
            with self.assertRaises(ValueError):
                parse_node_source(json.dumps(dict(original, port=443, ports=ports)))

    async def test_httpupgrade_hy2_mport_and_benign_query_params(self):
        # httpupgrade transport maps to ws + v2ray-http-upgrade: True
        vless_up = (
            'vless://e1fca2c2-2c04-45fa-bcc8-e34980dd4934@edge.example.invalid:443'
            '?security=tls&type=httpupgrade&host=cdn.example.invalid&path=%2Fup#up-node'
        )
        parsed = parse_link(vless_up)
        self.assertEqual(parsed['network'], 'ws')
        self.assertEqual(parsed['ws-opts'], {
            'path': '/up',
            'headers': {'Host': 'cdn.example.invalid'},
            'v2ray-http-upgrade': True,
        })

        # Benign client params are ignored without failing import
        benign_link = (
            'vless://e1fca2c2-2c04-45fa-bcc8-e34980dd4934@edge.example.invalid:443'
            '?security=reality&pbk=pub-key&sid=ab12&spx=%2F&spiderX=%2F&spider-x=%2F'
            '&authority=auth&tfo=1&uot=1&udp=1&upmbps=100&downmbps=200&aid=0'
            '&alterId=0&level=0&remark=r&remarks=rs&group=g#benign'
        )
        benign_node = parse_link(benign_link)
        self.assertEqual(benign_node['name'], 'benign')
        self.assertEqual(benign_node['reality-opts'], {'public-key': 'pub-key', 'short-id': 'ab12'})

        # Hysteria2 mport: range, multi-segment, and omitted :port
        hy2_range = parse_link('hy2://secret-pass@edge.example.invalid:443?sni=hy2.example&mport=20000-50000#hy2-r')
        self.assertEqual(hy2_range['port'], 443)
        self.assertEqual(hy2_range['ports'], '20000-50000')

        hy2_multi = parse_link('hysteria2://secret-pass@edge.example.invalid:443?mport=20000-30000,40000-50000#hy2-m')
        self.assertEqual(hy2_multi['ports'], '20000-30000,40000-50000')

        hy2_mport_only = parse_link('hy2://secret-pass@edge.example.invalid?mport=20000-50000#hy2-only')
        self.assertNotIn('port', hy2_mport_only)
        self.assertEqual(hy2_mport_only['ports'], '20000-50000')

        # Invalid mport values raise LinkImportError without leaking password
        for bad_mport in ('', 'abc', '50000-20000', '0-100', '1-70000', '20000-30000,'):
            with self.subTest(bad_mport=bad_mport), self.assertRaises(LinkImportError) as caught:
                parse_link(f'hy2://secret-pass@edge.example.invalid:443?mport={bad_mport}#bad')
            self.assertNotIn('secret-pass', str(caught.exception))

        # Unknown destructive transport/crypto parameters are still rejected safely
        for bad_param in ('ech=cfg', 'quicSecurity=aes', 'seed=abc'):
            with self.subTest(bad_param=bad_param), self.assertRaises(ValueError) as caught:
                parse_node_source(f'vless://secret-uuid@edge.example.invalid:443?security=tls&{bad_param}#bad')
            self.assertNotIn('secret-uuid', str(caught.exception))
            self.assertNotIn(bad_param, str(caught.exception))


class NodeImportApiTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.cfg = Config(data=copy.deepcopy(DEFAULTS), path=root / 'config.json')
        for key, value in {'CFG': self.cfg, 'STATE': ServiceState(), '_admin_password': 'preview'}.items():
            self.stack.enter_context(patch.object(web, key, value))
        self.start = self.stack.enter_context(patch.object(web, '_start_run', return_value=True))
        self.stack.enter_context(patch.object(web, 'reschedule'))
        self.client = TestClient(web.app)
        self.addCleanup(self.client.close)
        self.client.auth = (web.ADMIN_USER, 'preview')
        self.client.headers['X-Requested-With'] = 'XMLHttpRequest'
        self.assertEqual(self.client.get('/api/config').status_code, 200)

    def test_add_long_escaped_yaml_and_patch_formats(self):
        response = self.client.post('/api/subscriptions', json={'url': escaped_yaml(), 'name': '家宽'})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()['imported_nodes'], 14)
        sub = Config.load(self.cfg.path).subscriptions[0]
        self.assertEqual(sub['name'], '家宽')
        self.assertEqual(json.loads(sub['url'])['proxies'], sample_nodes())
        replacement = {'proxies': [sample_nodes()[0], {'type': 'http', 'password': 'private-secret'}]}
        response = self.client.patch('/api/subscriptions/' + sub['id'], json={'url': json.dumps(replacement)})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()['imported_nodes'], 1)
        self.assertEqual(response.json()['skipped_entries'], 1)
        self.assertNotIn('private-secret', self.cfg.path.read_text(encoding='utf-8'))
        before = self.cfg.path.read_bytes()
        self.start.reset_mock()
        for value in ('vmess://invalid-secret', ' ', 'https://example.invalid/' + 'x' * 3000,
                      'x' * (MAX_SOURCE_LENGTH + 1)):
            response = self.client.patch('/api/subscriptions/' + sub['id'], json={'url': value, 'enabled': False})
            self.assertEqual(response.status_code, 400, response.text)
            self.assertNotIn('invalid-secret', response.text)
            self.assertEqual(self.cfg.path.read_bytes(), before)
        self.start.assert_not_called()

    def test_subscription_url_preserved_and_duplicate_nodes_rejected(self):
        url = 'https://example.invalid/sub?token=fixture&value=1'
        response = self.client.post('/api/subscriptions', json={'url': url})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn('imported_nodes', response.json())
        self.assertEqual(self.cfg.subscriptions[0]['url'], url)
        response = self.client.post('/api/subscriptions', json={'url': sample_yaml()})
        self.assertEqual(response.status_code, 200)
        response = self.client.post('/api/subscriptions', json={'url': escaped_yaml()})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(len(self.cfg.subscriptions), 2)


if __name__ == '__main__':
    unittest.main()
