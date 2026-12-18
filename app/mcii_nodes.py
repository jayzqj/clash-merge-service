from collections import Counter
from datetime import datetime


class ReviewError(ValueError):
    pass


def rank(node):
    try:
        checked = datetime.fromisoformat(node['last_checked_at'].replace('Z', '+00:00')).timestamp()
    except (ValueError, AttributeError, KeyError):
        checked = 0
    latency = node.get('latency_ms')
    return (latency if isinstance(latency, (int, float)) and latency >= 0 else float('inf'),
            -checked, node['id'])


def collect(country, items, previous):
    rows = previous.copy()
    missing = 0
    for item in items:
        if item['status'] != 'healthy':
            continue
        sources = [{'id': int(source.get('id') or source.get('source_id')), 'name': source.get('name'),
                    'min_level': int(source.get('min_level') or 0)}
                   for source in item['sources']
                   if type(source.get('max_users')) in (int, float) and source['max_users'] == 0]
        if not sources:
            continue
        sources.sort(key=lambda source: source['min_level'])
        address = (item.get('exit_ip') or '').strip()
        if not address:
            missing += 1
            continue
        node = {key: item.get(key) for key in ('name', 'type', 'latency_ms', 'last_checked_at')}
        node.update(country=country, id=int(item['id']), exit_ip=address, sources=sources,
                    region=item.get('exit_region') or item.get('region') or item.get('city'))
        if address not in rows or rank(node) < rank(rows[address]):
            rows[address] = node
    return rows, missing


def unique(snapshots):
    rows = {}
    for snapshot in snapshots.values():
        for address, node in snapshot['rows'].items():
            if address not in rows or rank(node) < rank(rows[address]):
                rows[address] = node
    return rows


def select(rows, rules):
    eligible = (node for address, node in rows.items() if rules.get(address) != 'exclude')
    return sorted(eligible, key=lambda node: (rules.get(node['exit_ip']) != 'keep', rank(node)))


def allocate(nodes, capacities, owners, target, consolidate, levels=None):
    gap = target - sum(capacities.values())
    if gap > 0:
        raise ReviewError(f'可用节点 {target} 个，账号可分配 {sum(capacities.values())} 个，还缺 {gap} 个名额。'
                          '请增加可用账号或排除部分节点，原订阅已保留')
    retained = Counter(owners.get(node['exit_ip']) for node in nodes)
    ordered = sorted(capacities, key=lambda key: -min(capacities[key], retained[key]))
    if consolidate:
        best = {(0, 0): (0, ())}
        for key in ordered:
            for (size, space), (score, chosen) in list(best.items()):
                slot = size + 1, min(len(nodes), space + capacities[key])
                value = score + min(capacities[key], retained[key])
                if slot not in best or value > best[slot][0]:
                    best[slot] = value, chosen + (key,)
        ordered = min((size, chosen) for (size, space), (_, chosen) in best.items()
                      if space == len(nodes))[1]
    result = {key: [] for key in ordered}
    pending = []
    for node in nodes:
        owner = owners.get(node['exit_ip'])
        if owner in result and len(result[owner]) < capacities[owner]:
            result[owner].append(node)
        else:
            pending.append(node)
    for key in ordered:
        count = capacities[key] - len(result[key])
        result[key].extend(pending[:count])
        del pending[:count]
    if levels is not None:
        def required(node):
            return node['sources'][0]['min_level']

        if any(required(node) > levels[key] for key, rows in result.items() for node in rows):
            remaining = capacities.copy()
            result = {}
            for level in sorted({required(node) for node in nodes}, reverse=True):
                batch = [node for node in nodes if required(node) == level]
                eligible = {key: count for key, count in remaining.items() if levels[key] >= level and count}
                if sum(eligible.values()) < len(batch):
                    raise ReviewError(f'等级 {level} 及以上账号名额不足，请增加账号或调整节点选择')
                for key, rows in allocate(batch, eligible, owners, len(batch), False).items():
                    result.setdefault(key, []).extend(rows)
                    remaining[key] -= len(rows)
    return {key: rows for key, rows in result.items() if rows}
