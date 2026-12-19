import hashlib
import json
import re
import secrets
import time

import yaml

from app.merge import dedup_key, internal_server, unique_name
from app.purity_history import _replace_history


LIFETIME = 24 * 3600
GROUP = '本机核对'


def directory(cfg):
    path = cfg.path.parent / 'node-review'
    path.mkdir(mode=0o700, exist_ok=True)
    return path


def restriction(proxy):
    if internal_server(str(proxy.get('server', ''))):
        return '内网或保留地址'
    if str(proxy.get('type', '')).lower() in ('direct', 'reject', 'dns', 'openvpn'):
        return '非代理节点或内核不支持'
    if not proxy.get('server') or not proxy.get('type'):
        return '配置不完整'
    return ''


class Review:
    def __init__(self):
        self.groups = {}

    def add(self, reason, proxy):
        self.groups.setdefault(reason, []).append(dict(proxy))

    def removed(self, reason, before, after):
        retained = {dedup_key(proxy) for proxy in after}
        names = []
        for proxy in before:
            if dedup_key(proxy) not in retained:
                self.add(reason, proxy)
                names.append(proxy['name'])
        return names

    def save(self, cfg, rejections):
        rows = []
        for reason, labels in rejections.items():
            for label, proxy in zip(labels, self.groups.get(reason, []), strict=True):
                rows.append({'reason': reason, 'label': label, 'proxy': proxy})
        snapshot = secrets.token_hex(16)
        content = json.dumps({'id': snapshot, 'rows': rows}, ensure_ascii=False, default=str)
        _replace_history(directory(cfg) / 'latest.json', content.encode())
        cleanup(cfg)
        return snapshot


def load(cfg, snapshot):
    data = json.loads((directory(cfg) / 'latest.json').read_bytes())
    if data['id'] != snapshot:
        raise ValueError('报告已更新，请刷新后重新选择')
    return data['rows']


def describe(rows):
    for index, row in enumerate(rows):
        proxy = row['proxy']
        yield {'id': index, 'reason': row['reason'], 'label': row['label'],
               'protocol': str(proxy.get('type', '')), 'server': str(proxy.get('server', '')),
               'port': str(proxy.get('port', '')), 'blocked': restriction(proxy)}


def cleanup(cfg):
    for path in directory(cfg).glob('*.yaml'):
        try:
            if path.stat().st_mtime + LIFETIME <= time.time():
                path.unlink(missing_ok=True)
        except FileNotFoundError:
            pass


def link_id(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create(cfg, rows, ids):
    proxies = []
    used = {GROUP, 'DIRECT', 'REJECT', 'GLOBAL', 'PASS', 'REJECT-DROP', 'COMPATIBLE'}
    for index in dict.fromkeys(ids):
        if not 0 <= index < len(rows):
            raise ValueError('所选节点不在本轮报告中')
        proxy = dict(rows[index]['proxy'])
        if restriction(proxy):
            raise ValueError(restriction(proxy))
        proxy.pop('dialer-proxy', None)
        proxy['name'] = unique_name(str(proxy.get('name') or '未命名'), used)
        used.add(proxy['name'])
        proxies.append(proxy)
    if not proxies:
        raise ValueError('请先选择节点')
    doc = {'proxies': proxies, 'proxy-groups': [
        {'name': GROUP, 'type': 'select', 'proxies': [proxy['name'] for proxy in proxies]}],
        'rules': ['MATCH,' + GROUP]}
    cleanup(cfg)
    token = secrets.token_urlsafe(32)
    path = directory(cfg) / (link_id(token) + '.yaml')
    with path.open('xb') as output:
        output.write(yaml.safe_dump(doc, allow_unicode=True, sort_keys=False).encode())
    return token, len(proxies)


def download(cfg, token):
    if not re.fullmatch(r'[\w-]{43}', token, re.ASCII):
        return None
    path = directory(cfg) / (link_id(token) + '.yaml')
    try:
        if path.stat().st_mtime + LIFETIME <= time.time():
            path.unlink(missing_ok=True)
            return None
        return path.read_bytes()
    except FileNotFoundError:
        return None
