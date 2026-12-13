"""Read-only route preview. A selected pair is not an end-to-end probe."""
from ipaddress import ip_address

from default_rule import view as default_rule
from policy import domain_matches, explain, normalized_domain
from rule_options import normalize_options, source_matches


def _selected(routing, queue):
    index = routing.get('selection', {}).get(queue)
    if type(index) is not int or index < 0:
        return None
    return next((pair for pair in routing.get('queues', {}).get(queue, [])
                 if pair.get('index') == index and pair.get('exit') and pair.get('dns')), None)


def _comparison(candidate, draft_hash, routing):
    tx = candidate.get('transaction', {})
    if not (draft_hash and candidate.get('policy_sha256') and candidate.get('integrity')
            and candidate.get('journal_ok', True) and tx.get('status') in ('confirmed', 'rolled_back')):
        return 'Сравнить черновик с действующей политикой не удалось.'
    if candidate['policy_sha256'] != draft_hash:
        return 'Черновик отличается от действующей политики.'
    if not (tx.get('id') and tx['id'] == routing.get('transaction_id')
            and candidate.get('config_sha256') and candidate['config_sha256'] == routing.get('config_sha256')):
        return 'Действующий выбор выходов для этой версии не подтверждён.'
    if not routing.get('controller_fresh') or routing.get('runtime', {}).get('error'):
        return 'Нет свежего подтверждения от контроллера маршрутов.'
    return None


def _dns_owner(profiles, domain, source):
    # rule_compiler.compile_profiles: DNS ignores the future TCP/UDP connection.
    # An ID alone does not identify the rule: several rules can use one resolver.
    for rule in profiles:
        if not rule.get('enabled', True) and rule.get('kind') not in ('work', 'special'):
            continue
        if rule.get('domains'):
            if domain in {normalized_domain(item) for item in rule.get('exclude_domains', [])}:
                continue
            if not any(domain_matches(item, domain) for item in rule['domains']):
                continue
        elif not rule.get('source_networks') or rule.get('networks'):
            continue
        if source_matches(rule, source):
            return rule
    return None


def _dns_response(owner, query_type):
    if not owner:
        return None
    options = normalize_options(owner)
    response = options['dns_response']
    if query_type in response['query_types']:
        return response['mode'].upper()
    if (options['ip_family'], query_type) in (('ipv4_only', 'AAAA'), ('ipv6_only', 'A')):
        return 'NODATA'
    return None


def _active_value(routing, owner, field):
    last = owner['id'] == '__default__'
    if not last and not owner.get('fallback_pairs'):
        return owner[field]  # A fixed rule never uses the default queue.
    queue = 'default' if last else 'rule:' + owner['id']
    pair = _selected(routing, queue)
    expected = [owner, *owner['fallback_pairs']]
    if pair and pair['index'] < len(expected):
        option = expected[pair['index']]
        if pair['exit'] == option['exit'] and pair['dns'] == option['dns']:
            return pair[field]
    return None


def _address(value):
    try:
        if '%' not in value:
            return str(ip_address(value))
    except ValueError:
        pass
    return None


def inspect_route(policy, args, routing, candidate=None, draft_policy_sha256=None):
    """Build the same GET inspector for the overview and rule list, without I/O."""
    routing = routing or {}
    form = {key: args.get(key, default).strip() for key, default in (
        ('domain', ''), ('source', ''), ('network', ''), ('port', ''),
        ('via', 'home'), ('query_type', 'A'))}
    view = {'form': form, 'error': None, 'answer': None, 'external': False, 'active': None,
            'default_pair': _selected(routing, 'default'), 'default_rule': default_rule(policy),
            'comparison': _comparison(candidate or {}, draft_policy_sha256, routing)}
    if 'domain' not in args:
        return view
    try:
        if form['via'] not in ('home', 'external_tt'):
            raise ValueError('Выберите источник запроса.')
        if form['query_type'] not in ('A', 'AAAA'):
            raise ValueError('Выберите тип DNS-запроса A или AAAA.')
        if form['network'] not in ('', 'tcp', 'udp'):
            raise ValueError('Выберите протокол TCP или UDP.')
        port = form['port']
        if port and not (len(port) <= 5 and port.isascii() and port.isdecimal() and 1 <= int(port) <= 65535):
            raise ValueError('Укажите порт от 1 до 65535.')
        if form['source'] and not _address(form['source']):
            raise ValueError('Укажите IP устройства без маски сети и номера интерфейса.')
        address = _address(form['domain'])
        if not address and len(form['domain'].split('.')) == 4 and form['domain'].replace('.', '').isdigit():
            raise ValueError('Проверьте IPv4-адрес назначения.')
        destination = address or normalized_domain(form['domain'])
        view.update(destination=destination, is_ip=bool(address))
        if form['via'] == 'external_tt':
            view['external'] = True
            return view

        answer = explain(policy, destination, form['source'] or None,
                         network=form['network'] or None, port=int(port) if port else None)
        profiles = policy.get('profiles', [])
        route = profiles[answer['order'] - 1] if answer['matched'] else None
        dns = None if address else _dns_owner(profiles, destination, form['source'])
        response = None if answer['dns'] == 'blocked' else _dns_response(dns, form['query_type'])
        blocked = answer['exit'] == 'blocked'
        view.update(answer=answer, route_id=route['id'] if route else None, blocked=blocked,
                    dns_rule=dns['name'] if dns else 'По умолчанию', dns_id=dns['id'] if dns else None,
                    dns_response=response)
        if not (view['comparison'] or blocked or response):
            out = _active_value(routing, route or view['default_rule'], 'exit')
            resolver = None if address else _active_value(routing, dns or view['default_rule'], 'dns')
            if out in policy['exits'] and (address or resolver in policy['dns']):
                view['active'] = {'exit': out, 'dns': resolver}
            else:
                view['comparison'] = 'Ядро не сообщило выбор для этого правила.'
    except ValueError as error:
        view['error'] = str(error)
    except (KeyError, TypeError):
        view['error'] = 'Проверьте ошибки черновика в разделе «Изменения».'
    return view
