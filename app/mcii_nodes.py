from collections import Counter, defaultdict
from datetime import datetime
from math import ceil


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
        sources = [{'id': int(source.get('id') or source.get('source_id')), 'name': source.get('name')}
                   for source in item['sources']
                   if type(source.get('max_users')) in (int, float) and source['max_users'] == 0]
        if not sources:
            continue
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


def select(rows, targets, rules):
    groups = defaultdict(list)
    for address, node in rows.items():
        if targets.get(node['country']) and rules.get(address) != 'exclude':
            groups[node['country']].append(node)
    counts = {}
    errors = []
    for country, target in targets.items():
        pool = groups[country]
        pool.sort(key=lambda node: (rules.get(node['exit_ip']) != 'keep', rank(node)))
        forced = sum(rules.get(node['exit_ip']) == 'keep' for node in pool)
        if forced > target:
            errors.append(f'{country} 目标 {target}，强制保留 {forced}，超出 {forced-target}')
        counts[country] = min(len(pool), target)
    if errors:
        raise ReviewError('；'.join(errors) + '。请提高目标或取消部分强制保留')
    gap = sum(targets.values()) - sum(counts.values())
    while gap:
        active = [country for country in targets if counts[country] < len(groups[country])]
        if not active:
            break
        weight = sum(targets[country] for country in active)
        shares = {country: divmod(gap * targets[country], weight) for country in active}
        extras = gap - sum(amount for amount, remainder in shares.values())
        for index, country in enumerate(sorted(active, key=lambda key: -shares[key][1])):
            amount = min(shares[country][0] + (index < extras), len(groups[country]) - counts[country])
            counts[country] += amount
            gap -= amount
    return [node for country, count in counts.items() for node in groups[country][:count]]


def allocate(nodes, capacities, owners, target, consolidate):
    gap = target - sum(capacities.values())
    if gap > 0:
        raise ReviewError(f'还缺 {gap} 个名额，需增加 {ceil(gap/200)} 个满额账号或调低目标')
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
    return {key: rows for key, rows in result.items() if rows}
