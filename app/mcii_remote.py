import asyncio
import hashlib
import json
import re
import time
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin

import httpx

from app.mcii import ORIGIN, fingerprint
from app.mcii_nodes import ReviewError


class LoggedOut(ReviewError):
    pass


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def combination(item):
    return {key: item[key] for key in ('name', 'nodes', 'source_ids', 'follow_source_ids', 'rule_profile_id')}


def selection(item):
    pairs = sorted((node['node_id'], node['source_id']) for node in item['nodes'] or [])
    sources = set(item['source_ids'] or []) - {source for _, source in pairs}
    return pairs, sorted(sources), sorted(item['follow_source_ids'] or [])


def link(item):
    url = urljoin(ORIGIN, item['url'])
    if not fingerprint(url) or url == ORIGIN:
        raise ReviewError('原站未返回有效订阅地址')
    return url


class Remote:
    def __init__(self, token):
        self.token = token

    async def request(self, path, method='GET', data=None, **params):
        headers = {'Cookie': 'nodepool_session=' + self.token, 'Origin': ORIGIN.rstrip('/'),
                   'Referer': ORIGIN, 'Accept': 'application/json'}
        async with httpx.AsyncClient(timeout=20, trust_env=False) as client:
            for attempt in range(2):
                try:
                    response = await client.request(method, ORIGIN + 'api/v1/' + path, headers=headers,
                                                    json=data, params=params)
                    if response.status_code == 401:
                        raise LoggedOut('登录失效，请更新 Cookie')
                    if response.status_code == 429:
                        try:
                            detail = response.json()
                        except ValueError:
                            detail = None
                        message = detail.get('error') if isinstance(detail, dict) else None
                        if isinstance(message, str) and re.fullmatch(
                                r'节点更换过于频繁：今日已新增 \d+ 个节点，本次新增 \d+ 个，每日上限 \d+ 个，请明天再试或保留更多原有节点',
                                message):
                            raise ReviewError(message)
                        delay = response.headers.get('Retry-After', '')
                        try:
                            seconds = int(delay) if delay.isdigit() else parsedate_to_datetime(delay).timestamp() - time.time()
                        except (ValueError, TypeError, OverflowError):
                            seconds = 60
                        if attempt or seconds > 5 or method != 'GET':
                            raise ReviewError(f'原站限流（HTTP 429），请在 {max(1, int(seconds))} 秒后重试')
                        await asyncio.sleep(max(1, seconds))
                        continue
                    if not response.is_success:
                        if response.status_code == 400 and path.startswith('subscriptions'):
                            try:
                                detail = response.json()
                            except ValueError:
                                detail = None
                            if isinstance(detail, dict) and detail.get('error') == '所选节点不属于该来源或已不可用':
                                raise ReviewError('节点来源已变化或不可用，请重新同步节点后生成订阅')
                        raise ReviewError(f'原站请求失败（HTTP {response.status_code}）')
                    return response.json() if response.content else {}
                except (httpx.HTTPError, json.JSONDecodeError):
                    raise ReviewError('原站连接失败或响应异常') from None

    async def identity(self):
        profile = await self.request('me')
        user = profile['user']
        limits = profile.get('limits') or {}
        email = (user.get('email') or '').strip()
        limit = int(limits['nodes'] if 'nodes' in limits else user['node_limit'])
        used = (profile.get('usage') or {}).get('nodes')
        return {'id': str(int(user['id'])), 'name': email or '未绑定邮箱', 'email': email,
                'level': int(user.get('level') or 0),
                'limit': max(0, limit), 'used': int(used) if used is not None else None,
                'slots': int(limits.get('subscriptions', user.get('subscription_limit', 1)))}

    async def subscriptions(self):
        items = (await self.request('subscriptions'))['items']
        return {str(int(item['id'])): item for item in items}

    async def page(self, page, endpoint='nodes', **params):
        result = await self.request(endpoint, page=page, page_size=100, **params)
        items, total, size = result['items'], result['total'], result['page_size']
        if result['page'] != page or size < 1 or not isinstance(items, list) or total < 0:
            raise ReviewError('分页响应异常')
        if len(items) < min(size, total - (page - 1) * size):
            raise ReviewError('分页不完整')
        return items, page * size >= total

    async def restore_plan(self, backup):
        original = backup['body']
        needed = set(original['source_ids'] or []) | set(original['follow_source_ids'] or [])
        needed.update(node['source_id'] for node in original['nodes'])
        sources = set()
        page = 1
        while needed - sources:
            items, done = await self.page(page, endpoint='sources/catalog')
            sources.update(entry['id'] for entry in items if entry['enabled'])
            if done:
                break
            page += 1
        profiles = {entry['id'] for entry in (await self.request('rule-profiles'))['items']}
        available = set()
        for source in sorted({node['source_id'] for node in original['nodes']} & sources):
            page = 1
            while True:
                items, done = await self.page(page, source_id=source)
                available.update((item['id'], source) for item in items if item['status'] == 'healthy'
                                 and any(row['id'] == source for row in item['sources']))
                if done:
                    break
                page += 1
        body = dict(original)
        body['nodes'] = [node for node in original['nodes'] if (node['node_id'], node['source_id']) in available]
        for field in ('source_ids', 'follow_source_ids'):
            body[field] = [value for value in original[field] or [] if value in sources]
        if original['rule_profile_id'] and original['rule_profile_id'] not in profiles:
            body['rule_profile_id'] = None
        return body
