import asyncio
import json
import logging
import re
import time
from collections import Counter
from copy import deepcopy
from uuid import uuid4

from fastapi import HTTPException

from app import mcii, notify
from app.mcii_nodes import ReviewError, allocate, collect, select, unique
from app.mcii_remote import LoggedOut, Remote, combination, digest, link, selection
from app.purity_history import _replace_history
from app.schedule import now_cst


DEFAULT_COUNTRIES = ['CN', 'US', 'JP', 'KR', 'SG', 'HK', 'TW']


def stamp():
    return now_cst().strftime('%Y-%m-%d %H:%M:%S')


def describe(error):
    return str(error) if isinstance(error, ReviewError) else '处理失败，请检查原站数据和本地存储'


def pair(node):
    return {'node_id': node['id'], 'source_id': node['sources'][0]['id']}


def matches_nodes(item, choices, rows, level):
    pairs, extra, followed = selection(item)
    if extra or followed or len(pairs) != len(choices):
        return False
    actual = dict(pairs)
    if len(actual) != len(pairs) or actual.keys() != {choice['node_id'] for choice in choices.values()}:
        return False
    for address, choice in choices.items():
        source = actual.get(choice['node_id'])
        if source == choice['source_id']:
            continue
        node = rows.get(address)
        if not node or node['id'] != choice['node_id'] or not any(
                entry['id'] == source and entry.get('min_level', 0) <= level for entry in node['sources']):
            return False
    return True


class Manager:
    def __init__(self, cfg, maximum=200):
        self.cfg = cfg
        self.maximum = maximum
        self.path = cfg.path.parent / 'data' / 'mcii-manager.json'
        self.lock = asyncio.Lock()
        self.running = False
        self.state = json.loads(self.path.read_bytes()) if self.path.exists() else {
            'settings': {'times': [], 'enabled': False, 'notify': False},
            'accounts': {}, 'removed': {}, 'backups': {}, 'snapshots': {}, 'rules': {},
            'owners': {}, 'jobs': [], 'migration': {'imported': 0, 'duplicate': 0, 'invalid': 0,
                'pending': [row['session'] for row in mcii.read(cfg).values() if row.get('session')]}}
        self.accounts = self.state['accounts']
        self.jobs = self.state['jobs']
        renamed = False
        for account in self.accounts.values():
            if 'email' not in account:
                account['name'] = '邮箱待刷新'
            row = self.source(account)
            if row and self.name_source(account, row):
                renamed = True
        if renamed:
            self.cfg.save()
        for job in self.jobs:
            for detail in job.get('preview', {}).get('details', []):
                detail['name'] = self.accounts.get(detail['id'], {}).get('name', '已移除账号')
        self.save()

    def scope(self):
        return self.state.get('visible_countries', DEFAULT_COUNTRIES)

    def scoped_nodes(self):
        snapshots = self.state['snapshots']
        return unique({code: snapshots[code] for code in self.scope() if code in snapshots})

    def save(self):
        self.path.parent.mkdir(exist_ok=True, mode=0o700)
        _replace_history(self.path, json.dumps(self.state, ensure_ascii=False, separators=(',', ':')).encode())

    def client(self, account):
        if not account.get('session'):
            raise LoggedOut('缺少 Cookie')
        return Remote(mcii.cipher(self.cfg).decrypt(account['session'].encode()).decode())

    def source(self, account):
        return next((row for row in self.cfg.subscriptions if row['id'] == account.get('local')), None)

    @staticmethod
    def name_source(account, row):
        email = (account.get('email') or '').strip()
        if not email or not mcii.fingerprint(row['url']) or row.get('name') == 'mcii-' + email:
            return False
        row['name'] = 'mcii-' + email
        return True

    def manual(self, account):
        row = self.source(account)
        return bool(row and not row.get('enabled', True) and not account.get('auto'))

    def local(self, account, url=None, remove=False):
        row = self.source(account)
        if row and self.manual(account) and not remove:
            raise ReviewError('订阅源已手动禁用')
        saved = deepcopy(self.cfg.subscriptions)
        if url:
            if any(mcii.fingerprint(other['url'], remote=True) == mcii.fingerprint(url, remote=True)
                   for other in saved if other['id'] != account.get('local')):
                raise ReviewError('订阅地址已存在，请先确认关联')
            if not row:
                if len(saved) >= self.maximum:
                    raise ReviewError('本地订阅源数量达到上限')
                row = {'id': self.cfg.new_subscription_id(), 'name': 'MCII · #' + account['id']}
                self.cfg.data.setdefault('subscriptions', []).append(row)
            row.update(url=url, enabled=True)
            self.name_source(account, row)
        elif row:
            row['enabled'] = False
        if row:
            row['updated_at'] = stamp()
            try:
                self.cfg.save()
            except Exception:
                self.cfg.data['subscriptions'] = saved
                raise
            account.update(local=row['id'], auto=not url and not remove)

    async def inspect(self, remote, expected=None):
        identity = await remote.identity()
        if expected and identity['id'] != expected:
            raise ReviewError('账号 ID 不匹配，请通过新增账号添加')
        items = await remote.subscriptions()
        identity['items'] = self.summaries(items)
        return identity

    @staticmethod
    def summaries(items):
        return [dict(id=key, name=item['name'], count=len(item['nodes'] or []),
                     pairs=selection(item)[0])
                for key, item in items.items()]

    async def migrate(self):
        migration = self.state['migration']
        for encrypted in list(migration['pending']):
            try:
                identity = await self.inspect(self.client({'session': encrypted}))
                key = identity['id']
                if key in self.accounts or key in self.state['removed']:
                    status = 'duplicate'
                else:
                    self.accounts[key] = dict(identity, session=encrypted, valid=True)
                    status = 'imported'
            except LoggedOut:
                status = 'invalid'
            except Exception:
                continue
            migration[status] += 1
            migration['pending'].remove(encrypted)
            self.save()

    async def import_rows(self, body):
        lines = body['cookies'].splitlines()
        if not 1 <= len(lines) <= 100 or body.get('id') and len(lines) != 1:
            raise ReviewError('单次最多 100 行，更新指定账号时请仅填写一行')
        rows, valid = [], {}
        for index, line in enumerate(lines, 1):
            try:
                token = mcii.session(line)
                identity = await self.inspect(Remote(token), body.get('id'))
                key = identity['id']
                if key in valid:
                    raise ReviewError('批次内重复，跳过')
                valid[key] = (identity, token)
                rows.append(dict(line=index, id=key, name=identity['name'],
                                 action='更新 Cookie' if key in self.accounts else '新增'))
            except HTTPException:
                rows.append(dict(line=index, action='Cookie 格式错误，跳过'))
            except Exception as error:
                rows.append(dict(line=index, action=describe(error)))
        signature = digest([rows, body['cookies']])
        if body.get('confirm') != signature:
            return {'rows': rows, 'confirm': signature}
        for key, (identity, token) in valid.items():
            encrypted = mcii.cipher(self.cfg).encrypt(token.encode()).decode()
            self.accounts.setdefault(key, {}).update(identity, session=encrypted, valid=True)
        self.save()
        return {'saved': len(valid)}

    def backup(self, key, item, first=False):
        history = self.state['backups'].setdefault(key, [])
        entry = dict(id=uuid4().hex, remote=str(item['id']), time=stamp(), first=first,
                     updated=item.get('updated_at'), body=combination(item))
        history.insert(0, entry)
        changes = [row for row in history if not row['first']]
        history[:] = [row for row in history if row['first'] or row in changes[:10]]
        self.save()

    def takeover(self, key, remote, item):
        row = next((row for row in self.cfg.subscriptions if mcii.fingerprint(row['url'], remote=True)
                    == mcii.fingerprint(link(item), remote=True)), None)
        if row and any(other.get('local') == row['id'] for other in self.accounts.values()):
            raise ReviewError('该订阅源已关联其他账号')
        self.backup(key, item, True)
        self.accounts[key].update(remote=remote, local=row and row['id'], last=digest(selection(item)))
        if row and self.name_source(self.accounts[key], row):
            self.cfg.save()

    async def account_action(self, action, body):
        key = body['id']
        account = self.accounts[key]
        if action == 'remove':
            manual = self.manual(account)
            self.local(account, remove=True)
            self.state['removed'][key] = {field: account.get(field) for field in ('local', 'remote', 'paused', 'last')}
            self.state['removed'][key]['auto'] = not manual
            del self.accounts[key]
        elif action == 'clear':
            account.pop('session', None)
            account['valid'] = False
        elif action == 'manage':
            account['paused'] = False
        elif action == 'verify':
            try:
                account.update(await self.inspect(self.client(account), key), valid=True)
            except LoggedOut:
                account['valid'] = False
                self.save()
                raise
        elif action in ('takeover', 'rebind'):
            if account.get('remote'):
                raise ReviewError('已有托管组合')
            remote = body['remote']
            client = self.client(account)
            if (await client.identity())['id'] != key:
                raise ReviewError('账号身份发生变化')
            item = (await client.subscriptions())[remote]
            if action == 'rebind':
                old = self.state['removed'][key]
                if old['remote'] != remote or not self.source(old):
                    raise ReviewError('历史关联不匹配')
                account.update(old)
                del self.state['removed'][key]
            else:
                self.takeover(key, remote, item)
        elif action == 'restore':
            entry = next(row for row in self.state['backups'][key] if row['id'] == body['backup'])
            if entry['remote'] != account.get('remote'):
                raise ReviewError('备份不属于当前组合')
            client = self.client(account)
            item = (await client.subscriptions())[entry['remote']]
            plan = await client.restore_plan(entry)
            signature = digest([entry, plan, combination(item)])
            if body.get('confirm') != signature:
                return {'original': entry['body'], 'plan': plan, 'confirm': signature}
            self.backup(key, item)
            await client.request('subscriptions/' + entry['remote'], 'PUT', plan)
            account['paused'] = True
            self.save()
            restored = await client.subscriptions()
            current = restored[entry['remote']]
            if selection(current) != selection(plan) or current['name'] != plan['name'] or current['rule_profile_id'] != plan['rule_profile_id']:
                raise ReviewError('原站恢复结果与预览不符，已暂停托管，请核对原站组合')
            account['items'] = self.summaries(restored)
            self.state['owners'] = {address: owner for address, owner in self.state['owners'].items() if owner != key}
            row = self.source(account)
            if row:
                row['url'] = link(current)
                row['updated_at'] = stamp()
                self.cfg.save()
        else:
            raise ReviewError('未知操作')
        self.save()
        return {}

    def capacity(self, account):
        if not account['valid'] or account.get('paused') or self.manual(account):
            return 0
        if not account.get('remote') and len(account['items']) >= account['slots']:
            return 0
        managed = sum(item['count'] for item in account['items'] if item['id'] == account.get('remote'))
        occupied = max(sum(item['count'] for item in account['items']), account.get('used') or 0)
        return max(0, account['limit'] - (occupied - managed))

    async def refresh_profile(self, key):
        account = self.accounts[key]
        try:
            identity = await asyncio.wait_for(self.client(account).identity(), timeout=25)
            if identity['id'] != key:
                raise ReviewError('账号身份发生变化')
            account.update(identity)
            row = self.source(account)
            if row and self.name_source(account, row):
                self.cfg.save()
        except LoggedOut:
            account['valid'] = False
        except Exception:
            logging.warning('MCII 账号资料刷新失败，保留已有数据')
            return False
        self.save()
        return True

    async def refresh_options(self):
        for account in self.accounts.values():
            if not account['valid']:
                continue
            try:
                options = await asyncio.wait_for(self.client(account).request('options'), timeout=25)
            except LoggedOut:
                account['valid'] = False
                self.save()
                continue
            except asyncio.TimeoutError:
                raise ReviewError('源站目录读取超时，请稍后重试') from None
            countries = {row['code']: row['name'] for row in options['countries']}
            protocols = list(dict.fromkeys(options['types']))
            if (not countries or not protocols or any(not re.fullmatch('[A-Z]{2}', code)
                    or not isinstance(name, str) or not name.strip() for code, name in countries.items())
                    or any(not isinstance(value, str) or not value.strip() for value in protocols)):
                raise ReviewError('源站目录不完整，保留上次同步结果')
            self.state.update(countries=[dict(code=code, name=name) for code, name in countries.items()],
                              protocols=protocols, options_time=stamp(), options_epoch=time.time())
            self.save()
            return
        raise ReviewError('请先添加有效账号')

    def view(self):
        state = self.state
        accounts = []
        for key, account in self.accounts.items():
            public = {field: value for field, value in account.items() if field not in ('session', 'last', 'cleanup')}
            old = state['removed'].get(key, {})
            local = self.source(old)
            backups = [{field: entry[field] for field in ('id', 'time', 'first')}
                       for entry in state['backups'].get(key, []) if entry['remote'] == account.get('remote')]
            accounts.append(dict(public, capacity=self.capacity(account), manual=self.manual(account),
                                 backups=backups, previous=local and old.get('remote'),
                                 previousName=local and (local.get('name') or local['id'])))
        return dict(settings={field: state['settings'][field] for field in ('times', 'enabled', 'notify')},
                    accounts=accounts, rules=state['rules'], owners=state['owners'],
                    countries=state.get('countries', []),
                    protocols=state.get('protocols', []), options_time=state.get('options_time'),
                    visible_countries=self.scope(),
                    migration=dict(state['migration'], pending=len(state['migration']['pending'])),
                    nodes=list(self.scoped_nodes().values()),
                    snapshots={key: value['time'] for key, value in state['snapshots'].items()},
                    fetched={key: value['fetched'] for key, value in state['snapshots'].items() if 'fetched' in value},
                    last_sync=state.get('last_sync'),
                    jobs=[{key: value for key, value in job.items() if key not in ('pages', 'plan')}
                          for job in self.jobs])

    def preview(self):
        state = self.state
        if not self.scope():
            raise ReviewError('请先在国家管理中选择国家')
        missing = set(self.scope()) - state['snapshots'].keys()
        if missing:
            raise ReviewError('缺少完整结果，请先同步 ' + ', '.join(sorted(missing)))
        rows = self.scoped_nodes()
        selected = select(rows, state['rules'])
        capacities = {key: self.capacity(account) for key, account in self.accounts.items() if self.capacity(account)}
        total = len(selected)
        levels = {key: self.accounts[key].get('level', 0) for key in capacities}
        if any('min_level' not in node['sources'][0] for node in selected):
            raise ReviewError('节点缺少来源等级信息，请先重新同步节点')
        highest = max(levels.values(), default=0)
        if capacities:
            selected = [node for node in selected if node['sources'][0]['min_level'] <= highest]
        if any(state['rules'].get(node['exit_ip']) == 'keep' and node['sources'][0]['min_level'] > highest
               for node in rows.values()):
            raise ReviewError('强制保留节点需要更高等级的账号，已保留原订阅')
        groups = allocate(selected, capacities, state['owners'], len(selected),
                          len(selected) < state.get('target', 0), levels)
        if not selected:
            raise ReviewError('没有符合条件的出口，已保留原订阅')
        plan, details = {}, []
        for key, account in self.accounts.items():
            nodes = groups.get(key, [])
            if not nodes and (key not in capacities or not account.get('local') or account.get('auto')
                              or key not in state['owners'].values()):
                continue
            previous = next(({tuple(value) for value in item['pairs']} for item in account['items']
                             if item['id'] == account.get('remote')), set())
            choices = {node['exit_ip']: pair(node) for node in nodes}
            chosen = {(value['node_id'], value['source_id']) for value in choices.values()}
            plan[key] = dict(choices=choices, remote=account.get('remote'))
            details.append(dict(id=key, name=account['name'], count=len(nodes), capacity=capacities[key],
                                countries=dict(Counter(node['country'] for node in nodes)),
                                added=len(chosen - previous), removed=len(previous - chosen)))
        return {'plan': plan, 'details': details, 'total': total, 'count': len(selected),
                'rules': dict(Counter(value for address, value in state['rules'].items() if address in rows)),
                'confirm': digest([self.scope(), plan, details])}

    async def review(self, job):
        for key, account in self.accounts.items():
            if not account['valid'] or account.get('paused') or self.manual(account):
                continue
            try:
                job['current'] = key
                account.update(await self.inspect(self.client(account), key))
            except LoggedOut:
                account['valid'] = False
                job['warnings'].append(f'账号 {key} 登录失效')
            finally:
                job.pop('current', None)
        preview = self.preview()
        skipped = preview['total'] - preview['count']
        job['warnings'] = [text for text in job['warnings'] if not text.startswith('账号等级不足，已跳过')]
        if skipped:
            job['warnings'].append(f'账号等级不足，已跳过 {skipped} 个没有可用来源的节点')
        return preview

    async def cleanup(self, account, client, items):
        pending = account.get('cleanup')
        if not pending:
            return 0
        key = account['id']
        remote = account['remote']
        kept = items.get(remote)
        row = self.source(account)
        if (not kept or not kept['nodes'] or not row or not row.get('enabled', True)
                or not account.get('updated') or account.get('last') != digest(selection(kept))
                or mcii.fingerprint(row['url'], remote=True) != mcii.fingerprint(link(kept), remote=True)):
            raise ReviewError('托管链接或节点已变化，已保留旧组合')
        deleted = 0
        for code, expected in list(pending.items()):
            protected = {owner.get('local') for owner in self.accounts.values() if owner.get('local')}
            if any(source['id'] in protected and mcii.fingerprint(source['url'], remote=True) == expected['url']
                   for source in self.cfg.subscriptions):
                raise ReviewError('旧订阅源仍有关联账号，已保留')
            if code == remote or expected['url'] == mcii.fingerprint(link(kept), remote=True):
                raise ReviewError('旧链接与托管链接冲突')
            if code in items:
                item = items[code]
                if (digest(combination(item)) != expected['body']
                        or mcii.fingerprint(link(item), remote=True) != expected['url']):
                    raise ReviewError('旧组合已变化，请重新确认全部托管')
                self.backup(key, item)
                await client.request('subscriptions/' + code, 'DELETE')
                items = await client.subscriptions()
                if (code in items or remote not in items or link(items[remote]) != link(kept)
                        or selection(items[remote]) != selection(kept)):
                    raise ReviewError('删除结果未确认，请核对原站组合')
            saved = self.cfg.subscriptions
            remaining = [source for source in saved if mcii.fingerprint(source['url'], remote=True) != expected['url']]
            if len(remaining) != len(saved):
                self.cfg.data['subscriptions'] = remaining
                try:
                    self.cfg.save()
                except Exception:
                    self.cfg.data['subscriptions'] = saved
                    raise
                mcii.save(self.cfg)
            account['items'] = self.summaries(items)
            del pending[code]
            deleted += 1
            self.save()
        return deleted

    async def manage_account(self, key, task):
        account = self.accounts[key]
        if not account['valid'] or self.manual(account):
            raise ReviewError('登录失效或已手动禁用')
        client = self.client(account)
        profile = await client.identity()
        if profile['id'] != key:
            raise ReviewError('账号身份发生变化')
        items = await client.subscriptions()
        account.update(profile, items=self.summaries(items))
        if set(items) - set(task['items']) or account.get('remote') != task['remote']:
            raise ReviewError('组合已变化，请刷新后重新执行全部托管')
        if not account.get('remote') and items:
            if len(items) != 1:
                raise ReviewError('存在多个未绑定组合，请先指定托管组合')
            code = next(iter(items))
            self.takeover(key, code, items[code])
            task['remote'] = code
        remote = account.get('remote')
        if remote and remote not in items:
            raise ReviewError('托管组合已不存在')
        account.update(paused=False, managed=True)
        pending = account.setdefault('cleanup', {})
        for code, item in items.items():
            if code != remote:
                pending[code] = dict(url=mcii.fingerprint(link(item), remote=True), body=digest(combination(item)))
        self.save()
        if remote and not account.get('updated') and items[remote]['name'] == 'MCII · 自动订阅':
            rows = self.scoped_nodes()
            for job in self.jobs:
                previous = job.get('plan', {}).get(key)
                if (job['mode'] in ('generate', 'both') and previous and previous['remote'] == remote
                        and previous['choices'] and matches_nodes(items[remote], previous['choices'], rows, account['level'])):
                    self.local(account, link(items[remote]))
                    account.update(last=digest(selection(items[remote])), updated=stamp())
                    self.save()
                    break
        if not account.get('updated') or not remote:
            return '已托管，等待生成订阅'
        deleted = await self.cleanup(account, client, items)
        return f'已托管，已清理 {deleted} 个旧组合' if deleted else '已托管'

    async def publish(self, key, task):
        account = self.accounts[key]
        choices = task['choices']
        if account.get('remote') != task['remote'] or not self.capacity(account):
            raise ReviewError('账号关联或可用状态已变化')
        if not choices:
            self.local(account)
            return '已自动停用'
        client = self.client(account)
        items = await client.subscriptions()
        remote = account.get('remote')
        current = items[remote] if remote else None
        if not remote and len(items) >= account['slots']:
            raise ReviewError('请先确认接管已有组合')
        if len(choices) + sum(len(item['nodes'] or []) for code, item in items.items() if code != remote) > account['limit']:
            raise ReviewError('账号剩余名额已变化')
        desired = dict(name=current['name'] if current else 'MCII · 自动订阅', nodes=list(choices.values()),
                       source_ids=[], follow_source_ids=[], rule_profile_id=current['rule_profile_id'] if current else 0)
        rows = self.scoped_nodes()

        def matches(item):
            return matches_nodes(item, choices, rows, account.get('level', 0))

        result = '内容一致'
        if not current:
            existing_ids = set(items)
            created = await client.request('subscriptions', 'POST', desired)
            created = created.get('item') or created.get('subscription') or created
            if isinstance(created, dict) and created.get('id'):
                remote = str(int(created['id']))
            else:
                fresh = await client.subscriptions()
                matches = [code for code, item in fresh.items() if code not in existing_ids
                           and item['name'] == desired['name'] and matches(item)]
                if len(matches) != 1:
                    raise ReviewError('原站创建结果不明确，请验证账号后核对组合')
                remote = matches[0]
            account['remote'] = task['remote'] = remote
            self.save()
            result = '已创建'
        elif not matches(current):
            if digest(selection(current)) != account.get('last'):
                self.backup(key, current)
            await client.request('subscriptions/' + remote, 'PUT', desired)
            result = '已更新'
        if result != '内容一致':
            items = await client.subscriptions()
        current = items[remote]
        if not matches(current):
            raise ReviewError('原站写入结果与分配方案不符')
        self.local(account, link(current))
        account.update(last=digest(selection(current)), updated=stamp(), items=self.summaries(items))
        self.save()
        if account.get('cleanup'):
            await self.cleanup(account, client, items)
        await self.refresh_profile(key)
        return result

    async def generate(self, job):
        bulk = job['mode'] == 'manage-all'
        job['failed'].clear()
        for key, task in job['plan'].items():
            if key in job['done']:
                continue
            job['current'] = key
            self.save()
            try:
                operation = self.manage_account(key, task) if bulk else self.publish(key, task)
                job['done'][key] = await asyncio.wait_for(operation, timeout=60)
                if not bulk:
                    owners = self.state['owners']
                    for address in list(owners):
                        if owners[address] == key:
                            del owners[address]
                    owners.update(dict.fromkeys(task['choices'], key))
            except asyncio.TimeoutError:
                job['failed'][key] = '原站处理超过 60 秒，请核对后重试'
            except Exception as error:
                if isinstance(error, LoggedOut) and key in self.accounts:
                    self.accounts[key]['valid'] = False
                job['failed'][key] = describe(error)
            job.pop('current', None)
            self.save()
        if not job['failed']:
            if not bulk:
                self.state['target'] = job['preview']['count']
            job.pop('plan')

    def enqueue(self, mode, countries, scheduled=False):
        if mode not in ('sync', 'both', 'generate', 'manage-all'):
            raise ReviewError('任务类型无效')
        if mode in ('sync', 'both') and not countries:
            raise ReviewError('请先选择国家')
        job = dict(id=uuid4().hex, mode=mode, scheduled=scheduled, start=stamp(), status='queued',
                   pages={}, progress={}, errors={}, failed={}, done={}, history={}, warnings=[])
        if mode == 'manage-all':
            job['plan'] = {key: dict(remote=account.get('remote'), items=[row['id'] for row in account['items']])
                           for key, account in self.accounts.items() if account['valid'] and not self.manual(account)}
            if not job['plan']:
                raise ReviewError('没有可托管的账号')
            job['batch'] = list(job['plan'])
        elif mode != 'generate':
            for country in countries:
                job['pages'][country] = {}
                job['progress'][country] = dict(page=1, missing=0, count=0, fetched=0)
        self.jobs.insert(0, job)
        self.save()
        return job

    async def sync(self, job):
        pending = [country for country in job['pages'] if country not in job['errors']]

        async def worker(account):
            while pending and job['status'] == 'running':
                country = pending.pop(0)
                progress = job['progress'][country]
                progress['account'] = account['id']
                try:
                    client = self.client(account)
                    while job['status'] == 'running':
                        items, done = await client.page(progress['page'], countries=country, status='healthy')
                        rows, missing = collect(country, items, job['pages'][country])
                        if 'fetched' in progress:
                            progress['fetched'] += len(items)
                        progress.update(page=progress['page'] + 1, missing=progress['missing'] + missing, count=len(rows))
                        if done:
                            progress['completed_at'] = stamp()
                            self.state['snapshots'][country] = dict(rows=rows, time=progress['completed_at'],
                                                                    fetched=progress.get('fetched'))
                            del job['pages'][country]
                            progress['complete'] = True
                        else:
                            job['pages'][country] = rows
                        self.save()
                        if done:
                            break
                except LoggedOut:
                    account['valid'] = False
                    job['warnings'].append(f"账号 {account['id']} 登录失效")
                    pending.insert(0, country)
                    self.save()
                    return
                except Exception as error:
                    job['errors'][country] = describe(error)
                    self.save()

        while pending and job['status'] == 'running':
            available = [account for account in self.accounts.values() if account['valid']]
            if not available:
                break
            await asyncio.gather(*(worker(account) for account in available))
        if job['status'] == 'paused':
            return
        if pending:
            job.update(status='paused', reason='无可用登录凭据，请更新后继续')
            self.save()
            await self.alert(job)
            return
        rows = unique(self.state['snapshots'])
        if job['progress'] and not job['errors']:
            self.state['last_sync'] = stamp()
        self.state['rules'] = {key: rule for key, rule in self.state['rules'].items() if key in rows}
        job['history'] = {key: self.state['snapshots'][key]['time'] for key in job['errors']
                          if key in self.state['snapshots']}

    async def alert(self, job):
        settings = self.state['settings']
        if settings['notify'] and self.cfg.notify_enabled and self.cfg.wechat_webhook:
            messages = [job.get('reason'), *job['warnings']]
            for group in ('errors', 'failed'):
                messages.extend(f'{key} {value}' for key, value in job[group].items())
            if any(messages):
                await notify.send_wechat(self.cfg.wechat_webhook, 'MCII ' + job['start'] + '\n' +
                                         '\n'.join(filter(None, messages))[:1500])

    async def run(self, job):
        self.running = True
        try:
            job['status'] = 'running'
            self.save()
            if 'plan' not in job:
                await self.sync(job)
                if job['status'] == 'paused':
                    return
                if job['mode'] != 'sync':
                    review = await self.review(job)
                    plan = review.pop('plan')
                    job['preview'] = review
                    if not job['scheduled']:
                        job['status'] = 'review'
                        self.save()
                        return
                    job['plan'] = plan
                    self.save()
            if 'plan' in job:
                if job['mode'] != 'manage-all' and not job['done'] and not job['failed'] and not job['scheduled']:
                    review = await self.review(job)
                    plan = review.pop('plan')
                    if review != job['preview'] or plan != job['plan']:
                        job.pop('plan')
                        job.update(status='review', preview=review)
                        job['warnings'].append('方案已变化，请重新确认')
                        self.save()
                        return
                await self.generate(job)
        except Exception as error:
            job['reason'] = describe(error)
        finally:
            self.running = False
        job.update(status='failed' if job['errors'] or job['failed'] or job.get('reason') else 'finished',
                   ended=time.time())
        self.save()
        await self.alert(job)

    def tick(self, now):
        settings = self.state['settings']
        minute = now.strftime('%Y-%m-%d %H:%M')
        if self.state.get('minute') == minute:
            return
        self.state['minute'] = minute
        previous = len(self.jobs)
        self.jobs[:] = [job for job in self.jobs if time.time() - job.get('ended', time.time()) < 72 * 3600]
        countries = self.scope()
        if countries and settings['enabled'] and minute[-5:] in settings['times']:
            busy = any(job['status'] in ('queued', 'running', 'paused') for job in self.jobs)
            if busy:
                self.jobs.insert(0, dict(id=uuid4().hex, mode='both', scheduled=True, start=stamp(),
                                         status='skipped', reason='已有 MCII 任务', ended=time.time(),
                                         progress={}, warnings=[], failed={}, done={}, errors={}, history={}))
            else:
                self.enqueue('both', countries, True)
        if previous != len(self.jobs) or minute[-5:] in settings['times']:
            self.save()

    async def loop(self):
        retry = 0
        retry_options = 0
        profile_due = {}
        task = None
        try:
            while True:
                self.tick(now_cst())
                if not task or task.done():
                    if task:
                        try:
                            task.result()
                        except Exception:
                            logging.error('MCII 任务执行异常，请检查持久化文件和通知渠道')
                    if time.time() >= retry and self.state['migration']['pending']:
                        async with self.lock:
                            await self.migrate()
                        retry = time.time() + 300
                    job = next((job for job in reversed(self.jobs) if job['status'] in ('queued', 'running')), None)
                    if not job and not self.lock.locked():
                        key = next((key for key, account in self.accounts.items()
                                    if account['valid'] and time.time() >= profile_due.get(key, 0)), None)
                        if key:
                            async with self.lock:
                                updated = await self.refresh_profile(key)
                            profile_due[key] = time.time() + (3600 if updated else 300)
                    if (not job and not self.lock.locked() and time.time() >= retry_options
                            and time.time() - self.state.get('options_epoch', 0) >= 6 * 3600
                            and any(account['valid'] for account in self.accounts.values())):
                        async with self.lock:
                            try:
                                await self.refresh_options()
                            except Exception:
                                logging.warning('MCII 源站目录同步失败，5 分钟后重试')
                                retry_options = time.time() + 300
                    task = asyncio.create_task(self.run(job)) if job and not self.lock.locked() else None
                await asyncio.sleep(1)
        finally:
            if task:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def action(self, action, body):
        async with self.lock:
            if action == 'pause':
                job = next(job for job in self.jobs if job['id'] == body['id'])
                if job['status'] not in ('queued', 'running') or 'plan' in job:
                    raise ReviewError('仅可暂停同步任务')
                job.update(status='paused', reason='手动暂停')
            elif action == 'visibility':
                if self.running or any(job['status'] in ('queued', 'running', 'paused') for job in self.jobs):
                    raise ReviewError('请先完成或取消当前 MCII 任务，再修改同步范围')
                codes = body['countries']
                if not isinstance(codes, list) or not set(codes) <= {row['code'] for row in self.state.get('countries', [])}:
                    raise ReviewError('请从源站目录选择国家或地区')
                self.state['visible_countries'] = list(dict.fromkeys(codes))
            elif self.running:
                raise ReviewError('任务执行中，请稍后再试')
            elif action == 'countries':
                await self.refresh_options()
                return {}
            elif action == 'settings':
                times = sorted(set(body['times']))
                if (any(not re.fullmatch('(?:[01][0-9]|2[0-3]):[0-5][0-9]', value) for value in times)
                        or body['enabled'] and not times):
                    raise ReviewError('请检查定时时间')
                self.state['settings'] = dict(times=times, enabled=bool(body['enabled']), notify=bool(body['notify']))
            elif action == 'rules':
                rules = self.state['rules']
                for address in set(body['ips']) & unique(self.state['snapshots']).keys():
                    if body['rule'] in ('keep', 'exclude'):
                        rules[address] = body['rule']
                    else:
                        rules.pop(address, None)
            elif action == 'import':
                return await self.import_rows(body)
            elif action == 'manage-all':
                self.enqueue('manage-all', [])
            elif action == 'start':
                if body['mode'] == 'manage-all':
                    raise ReviewError('请从账号管理确认全部托管')
                if not self.scope():
                    raise ReviewError('请先在国家管理中选择国家')
                self.enqueue(body['mode'], self.scope())
            elif action in ('resume', 'cancel', 'retry', 'confirm', 'country'):
                job = next(job for job in self.jobs if job['id'] == body['id'])
                status = job['status']
                if action == 'cancel' and status in ('review', 'paused', 'queued'):
                    job.update(status='cancelled', ended=time.time())
                elif action == 'resume' and status == 'paused':
                    job.pop('reason', None)
                    job['status'] = 'queued'
                elif action == 'country' and body['country'] in job['errors']:
                    country = body['country']
                    retry = self.enqueue('sync', [country])
                    retry['pages'][country] = deepcopy(job['pages'][country])
                    retry['progress'][country] = deepcopy(job['progress'][country])
                elif action == 'retry' and status == 'failed' and job['failed']:
                    job.pop('ended', None)
                    job['status'] = 'queued'
                elif action == 'confirm' and status == 'review':
                    review = await self.review(job)
                    plan = review.pop('plan')
                    if body['confirm'] != review['confirm'] or job['preview'] != review:
                        job['preview'] = review
                        self.save()
                        raise ReviewError('方案已变化，请重新核对预览')
                    job.update(plan=plan, status='queued')
                else:
                    raise ReviewError('任务状态已变化')
            else:
                return await self.account_action(action, body)
            self.save()
            return {}
