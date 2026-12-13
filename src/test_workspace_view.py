"""Only synthetic local policies. Never run real network commands here."""
import copy
import json
import unittest
from unittest.mock import Mock, patch

import test_candidate_web as fixtures
from candidate_remote import RemoteError
from policy_sections import section_hashes
from workspace_view import bind_probe_snapshot, policy_hash, rule_changes


class WorkspaceTests(unittest.TestCase):
    setUp = fixtures.CandidateWebTests.setUp
    tearDown = fixtures.CandidateWebTests.tearDown

    def test_journal_always_read_and_never_derived_from_previous_mode(self):
        before = (self.root / 'policy.json').read_bytes()
        self.state['policy_sha256'] = policy_hash(json.loads(before))
        self.assertEqual(self.client.get('/ui/operation').json, {'state': 'same'})
        self.state['transaction'].update(status='pending', runtime_ready=False)
        self.assertEqual(self.client.get('/ui/operation').json['state'], 'pending')
        self.remote.call.side_effect = RemoteError('offline')
        result = self.client.get('/ui/operation')
        self.assertEqual((result.status_code, result.json), (503, {'state': 'unknown'}))
        self.assertEqual([x.args[0] for x in self.remote.call.call_args_list], ['status'] * 3)
        self.assertEqual(before, (self.root / 'policy.json').read_bytes())
        with self.client.session_transaction() as session:
            session.clear()
        self.assertEqual(self.client.get('/ui/operation').status_code, 302)
        self.assertEqual(self.remote.call.call_count, 3)

    def test_retry_only_busy_read_and_keep_editor_when_routing_is_unavailable(self):
        busy = RemoteError('Управление резервированием занято; обновите состояние')
        self.remote.call.side_effect = [busy, busy, busy]
        with patch('web.time.sleep'):
            response = self.client.get('/rules')
        self.assertEqual(response.status_code, 200)
        self.assertIn('Добавить правило', response.text)
        self.assertEqual([x.args[0] for x in self.remote.call.call_args_list], ['routing-status'] * 3)
        self.remote.call = Mock(side_effect=RemoteError('Нет связи'))
        self.assertEqual(self.client.get('/rules').status_code, 200)
        self.remote.call.assert_called_once_with('routing-status')

    def test_verified_rule_diff_is_invalidated_by_another_section(self):
        policy = json.loads((self.root / 'policy.json').read_bytes())
        self.state.update(policy_sha256=policy_hash(policy), policy_section_sha256=section_hashes(policy))
        self.assertIn('Изменений нет', self.client.get('/changes').text)
        draft = copy.deepcopy(policy)
        draft['profiles'][0]['name'] = 'Revision <changed>'
        (self.root / 'policy.json').write_text(json.dumps(draft))
        diff = self.client.get('/changes').text
        self.assertIn('Изменено · Revision &lt;changed&gt;', diff)
        self.assertNotIn('Revision <changed>', diff)
        draft['dns']['isp']['name'] = 'Other DNS'
        (self.root / 'policy.json').write_text(json.dumps(draft))
        self.assertNotIn('class="change-list"', self.client.get('/changes').text)


class PresentationTests(unittest.TestCase):
    def test_never_show_a_previous_success_for_a_new_pair_epoch(self):
        epoch = dict(boot_id='boot', config_sha256='cfg', transaction_id='tx')
        for field in [None, *epoch, 'no-controller']:
            with self.subTest(field=field):
                row = dict(kind='pair', status='up', name='Pair', config_sha256='cfg', transaction_id='tx')
                unrelated = dict(kind='https', status='down', name='Site', label='Ошибка')
                health = dict(boot_id='boot', checks=[row, unrelated], status='down')
                current = epoch if not field else {**epoch, field: 'changed'}
                bind_probe_snapshot(health, None if field == 'no-controller' else current)
                self.assertEqual(row['status'], 'stale' if field else 'up')
                self.assertEqual(health['status'], 'down')

    def test_rule_changes_include_port_family_and_order_without_private_output(self):
        first = dict(id='first', name='First', route_network='tcp', route_ports=[443],
                     udp_blocked_ports=[443], ip_family='ipv4_only', adguard='off',
                     dns_response={'mode':'nodata','query_types':['AAAA']})
        second = dict(id='second', name='Second')
        new_first = dict(id='first', name='First', route_ports=[8443])
        diff = rule_changes({'profiles':[first,second]}, {'profiles':[second,new_first]})
        fields = {k:(left,right) for k,left,right in diff[0]['fields']}
        self.assertEqual(fields['Порты назначения'], ('443','8443'))
        self.assertEqual(fields['Протокол'], ('TCP','TCP и UDP'))
        self.assertEqual(fields['Запрещённые порты UDP'], ('443','Нет'))
        self.assertEqual(fields['Семейство адресов'], ('Только IPv4','IPv4 и IPv6'))
        self.assertIn('AAAA', fields['Ответ DNS'][0])
        self.assertIn('AdGuard', fields)
        self.assertNotEqual(diff[1]['fields'][0][1], diff[1]['fields'][0][2])
