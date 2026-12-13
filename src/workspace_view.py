"""Read-only navigation, measurement binding and rule rows for the panel."""
import hashlib
import json

from default_rule import view as default_rule
from health_model import LABELS, CLASSES
from rule_options import NETWORKS, FILTERING, DNS_RESPONSES, FAMILIES


def operation_summary(state, draft_hash):
    """Only public, non-secret indicators. Never infer success from the UI clock."""
    if not state:
        return {'state': 'unknown'}
    tx = state.get('transaction') or {}
    phase = tx.get('status')
    if phase in ('prepared', 'pending', 'rollback_failed'):
        return {'state': phase, 'deadline': tx.get('deadline')}
    if (phase not in ('confirmed', 'rolled_back', 'schedule_failed')
            or not state.get('integrity') or not state.get('journal_ok', True)
            or not state.get('policy_sha256')):
        return {'state': 'unknown'}
    return {'state': 'same' if state['policy_sha256'] == draft_hash else 'draft'}


def bind_probe_snapshot(health, routing):
    """Match the current boot, verified routing bundle and accepted transaction.
    This says nothing about an in-progress operation; its journal is separate.
    """
    routing = routing or {}
    changed = False
    for row in health['checks']:
        if row.get('kind') != 'pair':
            continue
        if (routing.get('boot_id') and routing['boot_id'] == health.get('boot_id')
                and routing.get('config_sha256') and routing.get('transaction_id')
                and row.get('config_sha256') == routing['config_sha256']
                and row.get('transaction_id') == routing['transaction_id']):
            continue
        row.update(status='stale', label=LABELS['stale'], style=CLASSES['stale'],
                   detail='Результат не привязан к текущей конфигурации и операции.',
                   action='Дождитесь новой проверки пары и обновите страницу.')
        changed = True
    if not changed:
        return
    problems = [r for r in health['checks'] if r['status'] != 'up']
    priority = 'down' if any(r['status'] == 'down' for r in problems) else 'stale'
    health.update(status=priority, style=CLASSES[priority], problems=problems,
                  label='Требуют внимания: ' + str(len(problems)),
                  detail=' · '.join(r['name'] + ': ' + r['label'].lower() for r in problems[:5]))


def route_rows(policy, routing):
    """Keep ordered draft pairs separate from the controller's actual choice."""
    rows = []
    for profile in [*policy['profiles'], default_rule(policy)]:
        last = profile['id'] == '__default__'
        queue = 'default' if last else 'rule:' + profile['id']
        options = (routing or {}).get('queues', {}).get(queue, [])
        selection = (routing or {}).get('selection', {}).get(queue)
        chosen = next((p for p in options if p.get('index') == selection), None)
        preferences = (routing or {}).get('preferences', {})
        pin = preferences.get('pins', {}).get(queue)
        rows.append(dict(profile=profile, last=last, queue=queue, chosen=chosen,
                         pinned=bool(pin), removed=bool(pin and not any(p['id'] == pin for p in options)),
                         automatic=preferences.get('enabled', False)))
    return rows


def policy_hash(policy):
    return hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest()


def read_reference(directory):
    # Local, optional, rules only. Never return the file to the browser or trust
    # a stored revision; the candidate's canonical policy hash is authoritative.
    try:
        with (directory/'ui-confirmed-rules.json').open('rb') as stream:
            data = stream.read(256 * 1024 + 1)
        if len(data) <= 256 * 1024:
            rules = json.loads(data)
            if isinstance(rules, list):
                return rules
    except (OSError, ValueError, RecursionError):
        pass
    return None


def confirmed_policy(policy, state, reference):
    # Reconstitute only if *all* fields match the server, including non-rule sections.
    if not state or not state.get('integrity') or not state.get('journal_ok', True):
        return None
    if (state.get('transaction') or {}).get('status') not in ('confirmed', 'rolled_back'):
        return None
    if reference is None:
        return None
    old = dict(policy, profiles=reference)
    if policy_hash(old) == state.get('policy_sha256'):
        return old
    return None


def _rule_fields(rule):
    """Human values for the allowlisted rule editor fields, never raw configs."""
    if not rule:
        return {}
    def names(key, empty='Нет'):
        return ', '.join(map(str, rule.get(key, []))) or empty
    dns = rule.get('dns_response') or {}
    mode = dns.get('mode', 'forward')
    response = DNS_RESPONSES.get(mode, mode)
    if dns.get('query_types'):
        response += ' · ' + ', '.join(dns['query_types'])
    return {
        'Название': rule['name'],
        'Состояние': 'Включено' if rule.get('enabled', True) else 'Выключено',
        'Назначение': {'work':'Рабочие ресурсы', 'special':'Специальные ресурсы',
                       'public':'Обычный интернет'}.get(rule.get('kind'), 'Не указано'),
        'Режим': 'Только DNS' if rule.get('dns_only') else 'Маршрут и DNS',
        'Выход': rule.get('exit', '—'), 'DNS': rule.get('dns', '—'),
        'Резервы': ' → '.join(f"{p['exit']} / {p['dns']}" for p in rule.get('fallback_pairs', [])) or 'Нет',
        'Прежние резервы': names('fallback'),
        'Домены': names('domains'), 'Исключения': names('exclude_domains'),
        'Адреса назначения': names('networks'), 'Устройства': names('source_networks','Все'),
        'Протокол': NETWORKS.get(rule.get('route_network', 'any'), 'Неизвестен'),
        'Порты назначения': names('route_ports','Все'),
        'Запрещённые порты UDP': names('udp_blocked_ports'),
        'Семейство адресов': FAMILIES.get(rule.get('ip_family','auto'), 'Неизвестно'),
        'Ответ DNS': response, 'AdGuard': FILTERING.get(rule.get('adguard','inherit'), 'Неизвестно'),
        'Группы доменов': ' · '.join(line.strip()[1:].strip() for line in
                             rule.get('domain_document','').splitlines() if line.strip().startswith('#')) or 'Нет',
    }


def rule_changes(old, new):
    if old is None:
        return []
    before = {p['id']: p for p in old['profiles']}
    after = {p['id']: p for p in new['profiles']}
    changes = []
    for key in dict.fromkeys([*before, *after]):
        a, b = before.get(key), after.get(key)
        if a == b:
            continue
        label = 'Новое' if not a else 'Удаляется' if not b else 'Изменено'
        left, right = _rule_fields(a), _rule_fields(b)
        fields = [(k, left.get(k,'—'), right.get(k,'—')) for k in (left or right)
                  if left.get(k) != right.get(k)]
        changes.append(dict(name=(b or a)['name'], label=label, fields=fields))
    if [k for k in before if k in after] != [k for k in after if k in before]:
        order = lambda rows: ' → '.join(f"{i}. {p['name']} ({k})" for i,(k,p) in enumerate(rows.items(),1))
        changes.append(dict(name='Порядок правил', label='Изменён',
                            fields=[('Приоритет',order(before),order(after))]))
    return changes
