import asyncio
import base64
import hashlib
import json
import logging
import re
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

import httpx
from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException
from pydantic import BaseModel, Field

from app import runtime
from app.purity_history import _replace_history
from app.schedule import now_cst


class Follow(BaseModel):
    source_id: int = Field(gt=0, strict=True)
    name: str = Field(min_length=1, max_length=256)


ORIGIN = 'https://proxy.mcii.cc/'


def fingerprint(url, *, remote=False):
    if not url.startswith(ORIGIN):
        return None
    if not remote:
        return hashlib.sha256(url.encode()).hexdigest()
    parts = urlsplit(url)
    query = urlencode([(key, value) for key, value in parse_qsl(parts.query, keep_blank_values=True) if key != 'format'])
    canonical = parts.path + ('?' + query if query else '')
    return hashlib.sha256(canonical.encode()).hexdigest()


def read(cfg):
    path = cfg.path.parent / 'data' / 'mcii.json'
    return json.loads(path.read_bytes()) if path.exists() else {}


def save(cfg, updates=None):
    cache = read(cfg)
    cache.update(updates or {})
    saved = {fingerprint(row['url']) for row in cfg.subscriptions}
    cache = {key: value for key, value in cache.items() if key in saved}
    directory = cfg.path.parent / 'data'
    directory.mkdir(mode=0o700, exist_ok=True)
    _replace_history(directory / 'mcii.json', json.dumps(cache, ensure_ascii=False).encode())


def cipher(cfg):
    secret = runtime._ensure_token(cfg.path.parent / 'data', 'mcii.key')
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(secret.encode()).digest()))


def session(value):
    value = re.sub(r'^cookie:\s*', '', value.strip(), flags=re.I)
    for part in value.split(';'):
        key, _, token = part.strip().partition('=')
        if key == 'nodepool_session' and re.fullmatch(r'[a-zA-Z0-9._~-]{1,512}', token):
            return token
    raise HTTPException(400, '请填写 nodepool_session=… 格式的登录 Cookie')


async def fetch(token):
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=False, trust_env=False) as client:
            response = await client.get(ORIGIN + 'api/v1/subscriptions',
                                        headers={'Cookie': 'nodepool_session=' + token})
        if response.status_code in (401, 403) or response.is_redirect:
            raise HTTPException(400, 'MCII 登录失效或访问被拒绝，请更新登录 Cookie')
        response.raise_for_status()
        items = response.json()['items']
        if not isinstance(items, list):
            raise ValueError
        return {fingerprint(urljoin(ORIGIN, item['url']), remote=True): item for item in items}
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
        raise HTTPException(502, 'MCII 订阅接口请求失败或响应格式异常') from None


def snapshot(item, encrypted):
    if not item:
        raise HTTPException(400, '该账号下未找到此订阅，请核对链接和登录 Cookie')
    try:
        if 'follow_details' not in item and 'follow_source_ids' not in item:
            raise ValueError
        names = {int(row['source_id']): row.get('name') for row in item.get('follow_details') or []}
        for source_id in item.get('follow_source_ids') or []:
            names.setdefault(int(source_id), None)
        follows = [Follow(source_id=source_id, name=name or f'来源 #{source_id}').model_dump()
                   for source_id, name in names.items()]
    except (TypeError, AttributeError, KeyError, ValueError):
        raise HTTPException(502, 'MCII 跟随来源格式异常') from None
    return {'session': encrypted, 'follows': follows, 'updated': now_cst().strftime('%Y-%m-%d %H:%M:%S')}


async def prepare(cfg, urls, cookie, previous='', clear=False):
    keys = {fingerprint(url): fingerprint(url, remote=True) for url in urls if url.startswith(ORIGIN)}
    if not keys:
        if cookie:
            raise HTTPException(400, '登录 Cookie 仅适用于 MCII')
        return {}
    if clear:
        return {key: {'follows': []} for key in keys}
    if cookie:
        token = session(cookie)
        encrypted = cipher(cfg).encrypt(token.encode()).decode()
    else:
        encrypted = read(cfg).get(fingerprint(previous), {}).get('session')
        if not encrypted:
            return {}
        try:
            token = cipher(cfg).decrypt(encrypted).decode()
        except InvalidToken:
            raise HTTPException(400, '请重新配置 MCII 登录 Cookie') from None
    items = await fetch(token)
    return {key: snapshot(items.get(remote), encrypted) for key, remote in keys.items()}


async def refresh(cfg):
    cache = read(cfg)
    for row in list(cfg.subscriptions):
        url = row['url']
        key = fingerprint(url)
        entry = cache.get(key, {})
        if not entry.get('session'):
            continue
        try:
            updates = await prepare(cfg, [url], '', url)
        except HTTPException as exc:
            updates = {key: {**entry, 'error': exc.detail}}
        if read(cfg).get(key) == entry:
            save(cfg, updates)


async def refresh_loop(cfg):
    while True:
        try:
            await refresh(cfg)
        except Exception:
            logging.getLogger(__name__).error('MCII 自动刷新失败，请检查数据文件')
        await asyncio.sleep(300)


def lookup(rows, cache, exclude=None):
    owners = {}
    missing = 0
    for row in rows:
        key = fingerprint(row['url'])
        if not key or row['id'] == exclude:
            continue
        if not cache.get(key, {}).get('session') or cache[key].get('error'):
            missing += 1
        if key not in cache:
            continue
        for follow in cache[key]['follows']:
            owners.setdefault(follow['source_id'], []).append(row.get('name') or row['id'])
    return owners, missing


def describe(rows, existing, cache):
    for row in rows:
        key = fingerprint(row['url'])
        if not key:
            continue
        owners, missing = lookup(existing, cache, row['id'])
        info = cache.get(key, {})
        row['mcii'] = {'configured': bool(info.get('session')), 'error': info.get('error'),
                       'updated': info.get('updated'), 'missing': missing, 'follows': [
            {**follow, 'owners': owners.get(follow['source_id'], [])} for follow in info.get('follows', [])]}
