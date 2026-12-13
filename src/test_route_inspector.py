from copy import deepcopy
from pathlib import Path
import unittest
from unittest.mock import patch

from flask import Flask, render_template, request
from jinja2 import ChoiceLoader, DictLoader, StrictUndefined

ROOT = Path(__file__).resolve().parent
from route_inspector import inspect_route


def profile(key, **overrides):
    return {'id': key, 'name': key.upper(), 'kind': 'public', 'domains': ['*.example'],
            'exit': 'vpn', 'dns': 'vpn-dns', **overrides}


def policy():
    return {'profiles': [profile('names', dns_only=True, dns='resolver',
                                 fallback_pairs=[{'exit': 'vpn', 'dns': 'other-dns'}]),
                         profile('site', route_network='tcp', route_ports=[443])],
            'exits': {'direct': {'name': 'Direct'}, 'vpn': {'name': 'VPN'}},
            'dns': {key: {'name': key.upper()} for key in ('resolver', 'vpn-dns', 'other-dns')},
            'default_exit': 'direct', 'default_dns': 'resolver',
            'failover': {'priority': ['direct','vpn'], 'dns_by_exit': {'direct':'resolver','vpn':'vpn-dns'}}}


def routing():
    return {'selection': {'default': 1, 'rule:names': 1}, 'controller_fresh': True,
            'transaction_id': 'tx', 'config_sha256': 'cfg', 'observed_at': 100,
            'queues': {'default': [{'index': 0, 'exit': 'direct', 'dns': 'resolver'},
                                   {'index': 1, 'exit': 'vpn', 'dns': 'vpn-dns'}],
                       'rule:names': [{'index': 0, 'exit': 'vpn', 'dns': 'resolver'},
                                      {'index': 1, 'exit': 'vpn', 'dns': 'other-dns'}]}}


STATUS = {'integrity': True, 'transaction': {'id': 'tx', 'status': 'confirmed'},
          'policy_sha256': 'saved', 'config_sha256': 'cfg', 'journal_ok': True}
QUERY = {'domain': 'Site.Example.', 'network': 'tcp', 'port': '443'}


class InspectorTests(unittest.TestCase):
    def test_scoped_query_preserves_policy_and_result(self):
        doc = policy()
        doc['profiles'][1]['source_networks'] = ['192.0.2.0/24']
        initial = deepcopy(doc)
        result = inspect_route(doc, dict(QUERY, source='192.0.2.17'), routing(), STATUS, 'saved')
        self.assertEqual(result['answer']['order'], 2)
        self.assertEqual((result['dns_id'], result['route_id']), ('names', 'site'))
        self.assertEqual(result['answer']['dns'], 'resolver')
        self.assertEqual(result['active'], {'dns':'other-dns', 'exit':'vpn'})
        self.assertIn('IP устройства', inspect_route(doc, QUERY, None)['error'])
        self.assertIsNone(inspect_route(doc, dict(QUERY, source='198.51.100.1'), None)['route_id'])
        self.assertEqual(doc, initial)

    def test_dns_only_uses_own_queue_when_transport_falls_through(self):
        result = inspect_route(policy(), dict(QUERY, network='udp'), routing(), STATUS, 'saved')
        self.assertFalse(result['answer']['matched'])
        self.assertEqual(result['answer']['exit'], 'direct')
        self.assertEqual(result['active'], {'dns':'other-dns', 'exit':'vpn'})

    def test_no_default_dns_substitution_on_mismatch_or_missing_choice(self):
        wrong_pair = routing()
        wrong_pair['queues']['rule:names'][1]['dns'] = 'vpn-dns'
        for state, snapshot in [
            (dict(STATUS, policy_sha256='other'), routing()),
            (dict(STATUS, config_sha256='other'), routing()),
            (dict(STATUS, journal_ok=False), routing()),
            (dict(STATUS, integrity=False), routing()),
            (dict(STATUS, transaction={'status':'pending','id':'tx'}), routing()),
            (STATUS, dict(routing(), transaction_id='previous')),
            (STATUS, dict(routing(), controller_fresh=False)),
            (STATUS, dict(routing(), runtime={'error':'unavailable'})),
            (STATUS, dict(routing(), selection={'default':1})),
            (STATUS, wrong_pair), (STATUS, None), (None, None)
        ]:
            with self.subTest(state=state, snapshot=snapshot):
                result = inspect_route(policy(), QUERY, snapshot, state, 'saved')
                self.assertIsNone(result['active'])
                self.assertTrue(result['comparison'])
                self.assertEqual(result['answer']['dns'], 'resolver')

    def test_response_exceptions_are_limited_to_first_dns_owner(self):
        doc = policy()
        doc['profiles'][0]['dns_response'] = {'mode':'nodata','query_types':['AAAA']}
        doc['profiles'][1]['dns_response'] = {'mode':'nxdomain','query_types':['A']}
        self.assertIsNone(inspect_route(doc, QUERY, None)['dns_response'])
        r = inspect_route(doc, dict(QUERY, query_type='AAAA'), routing(), STATUS, 'saved')
        self.assertEqual(r['dns_response'], 'NODATA')
        self.assertIsNone(r['active'])

    def test_ip_uses_network_rule_without_dns(self):
        doc = policy()
        doc['profiles'].insert(0, profile('cidr', domains=[], networks=['2001:db8::/32']))
        result = inspect_route(doc, {'domain':'2001:db8::8'}, routing(), STATUS, 'saved')
        self.assertEqual(result['route_id'], 'cidr')
        self.assertIsNone(result['answer']['dns'])
        self.assertEqual(result['active'], {'dns':None,'exit':'vpn'})
        doc['profiles'][0]['ip_family'] = 'ipv4_only'
        self.assertTrue(inspect_route(doc, {'domain':'2001:db8::8'}, None)['blocked'])

    def test_disabled_protected_and_udp_prohibition(self):
        for rule in [profile('closed', kind='work', enabled=False),
                     profile('udp', udp_blocked_ports=[443], dns_only=True)]:
            doc = policy()
            doc['profiles'].insert(0, rule)
            result = inspect_route(doc, dict(QUERY, network='udp'), routing(), STATUS, 'saved')
            self.assertTrue(result['blocked'])
            self.assertIsNone(result['active'])

    def test_bad_input_and_required_transport(self):
        for field, value in [('port','-1'),('port','65536'),('port','1_0'),('port',''),
                             ('source','192.0.2.0/24'),('domain','https://invalid/path'),
                             ('domain','333.0.0.1'),('network','sctp'),('network',''),
                             ('query_type','invalid'), ('via','other')]:
            with self.subTest(field=field,value=value):
                result = inspect_route(policy(), {**QUERY, field:value}, None)
                self.assertTrue(result['error'])
                self.assertIsNone(result['answer'])

    def test_external_tt_and_empty_form_do_not_call_home_policy(self):
        with patch('route_inspector.explain', side_effect=AssertionError):
            self.assertIsNone(inspect_route(policy(), {}, None)['answer'])
            external = inspect_route(policy(), dict(QUERY, via='external_tt'), routing(), STATUS, 'saved')
        self.assertTrue(external['external'])
        self.assertIsNone(external['answer'])
        self.assertIsNone(external['active'])


class TemplateTests(unittest.TestCase):
    def render(self, query, health=None, metadata_error=None, template='overview.html'):
        app = Flask(__name__, template_folder=str(ROOT/'templates'))
        app.jinja_env.undefined = StrictUndefined
        app.jinja_loader = ChoiceLoader([
            DictLoader({'base.html':'{% block heading %}{% endblock %}{% block content %}{% endblock %}'}),
            app.jinja_loader])
        app.jinja_env.filters['utc_time'] = str
        for endpoint in ('rule_form','default_rule_form','clients_page','page','routing_history'):
            app.add_url_rule('/'+endpoint, endpoint)
        doc = policy()
        doc['exits']['vpn']['native'] = {'private':'PRIVATE-FIXTURE-NOT-FOR-UI'}
        doc['profiles'][1]['name'] = '<script>alert(1)</script>'
        with app.test_request_context('/overview', query_string=query):
            return render_template(template, policy=doc, routing=routing(),
                inspector=inspect_route(doc, request.args, routing(), STATUS, 'different'),
                name='overview', metadata_error=metadata_error, health=health or {
                    'checks':[], 'status':'unknown', 'label':'Нет данных','detail':'Нет снимка'})

    def test_draft_and_active_separate_when_different(self):
        html = self.render(QUERY)
        self.assertIn('Черновик отличается', html)
        self.assertIn('vpn · DNS: vpn-dns', html)
        self.assertNotIn('С учётом выбора ядра', html)
        self.assertNotIn('PRIVATE-FIXTURE', html)
        self.assertNotIn('<script>', html)
        self.assertIn('&lt;script&gt;', html)
        self.assertIn('Нет снимка', html)
        self.assertIn('method="get"', html)

    def test_invalid_and_external_render_no_home_result(self):
        html = self.render({'domain':'"><script>alert(1)</script>'}, template='route_inspector.html')
        self.assertNotIn('<script>', html)
        self.assertIn('role="alert"', html)
        html = self.render(dict(QUERY, via='external_tt'), template='route_inspector.html')
        self.assertIn('вне Фарватера', html)
        self.assertNotIn('route-ribbon', html)
        self.assertNotIn('Черновик отличается', html)

    def test_partial_or_stale_monitor_is_not_green(self):
        html = self.render({}, {'checks':[], 'status':'up','label':'Все проверки пройдены'}, 'unavailable')
        self.assertNotIn('Все проверки пройдены', html)
        problem = {'id':'hidden', 'status':'stale','name':'Probe','label':'Нет свежих данных','kind':'pair'}
        html = self.render({}, {'checks':[problem], 'problems':[problem],
                               'status':'stale','label':'Требуют внимания: 1','events':[]})
        self.assertIn('Есть устаревшие данные', html)
        self.assertIn('check=hidden', html)
        self.assertIn('#check-hidden', html)


if __name__ == '__main__':
    unittest.main()
