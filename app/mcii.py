import hashlib
import json
from urllib.parse import parse_qsl, urlencode, urlsplit

from pydantic import BaseModel, Field

from app.purity_history import _replace_history
from app.schedule import now_cst


class Follow(BaseModel):
    source_id: int = Field(gt=0, strict=True)
    name: str = Field(min_length=1, max_length=256)


class Snapshot(BaseModel):
    fingerprint: str = Field(pattern='^[a-f0-9]{64}$')
    follows: list[Follow] = Field(max_length=500)


def fingerprint(url):
    if not url.startswith('https://proxy.mcii.cc/'):
        return None
    parts = urlsplit(url)
    query = urlencode([(key, value) for key, value in parse_qsl(parts.query, keep_blank_values=True) if key != 'format'])
    canonical = parts.path + ('?' + query if query else '')
    return hashlib.sha256(canonical.encode()).hexdigest()


def read(cfg):
    path = cfg.path.parent / 'mcii.json'
    return json.loads(path.read_bytes()) if path.exists() else {}


def sync(cfg, items):
    cache = read(cfg)
    stamp = now_cst().strftime('%Y-%m-%d %H:%M:%S')
    for item in items:
        cache.pop(item.fingerprint, None)
        cache[item.fingerprint] = {'follows': [row.model_dump() for row in item.follows], 'updated': stamp}
    saved = {fingerprint(row['url']) for row in cfg.subscriptions}
    keep = saved | set(list(cache)[-400:])
    cache = {key: value for key, value in cache.items() if key in keep}
    _replace_history(cfg.path.parent / 'mcii.json', json.dumps(cache, ensure_ascii=False).encode())
    return sum(item.fingerprint in saved for item in items)


def lookup(rows, cache, exclude=None):
    owners = {}
    missing = 0
    for row in rows:
        key = fingerprint(row['url'])
        if not key or row['id'] == exclude:
            continue
        if key not in cache:
            missing += 1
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
        row['mcii'] = {'updated': info.get('updated'), 'missing': missing, 'follows': [
            {**follow, 'owners': owners.get(follow['source_id'], [])} for follow in info.get('follows', [])]}
