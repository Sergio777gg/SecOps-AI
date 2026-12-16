from dataclasses import replace
import unittest
from unittest.mock import patch

from secops.pair_telegram import wait_for_owner
from secops.telegram_bridge import SecOpsBot


class FakeBotAPI:
    def __init__(self):
        self.calls = []

    def call(self, method, **payload):
        self.calls.append((method, payload))
        if method == 'sendMessage':
            return {'message_id': len(self.calls)}
        return True


def make_query(approval, action='aprobar', sender=42, conversation=42, kind='private'):
    return {'id': 'callback', 'from': {'id': sender}, 'data': action + ':' + approval.nonce,
            'message': {'message_id': approval.message_id, 'chat': {'id': conversation, 'type': kind}}}


class TelegramApprovalTests(unittest.TestCase):
    def setUp(self):
        self.api = FakeBotAPI()
        self.bot = SecOpsBot(self.api, 42, 'test-gateway')

    def test_foreign_senders_and_groups_cannot_read_or_approve(self):
        self.bot.propose('bloquear', 'Prueba')
        pending = self.bot.pending
        self.api.calls.clear()
        with patch('secops.telegram_bridge.chat.snapshot') as read, patch('secops.telegram_bridge.firewall') as write:
            self.bot.update({'message': {'from': {'id': 17}, 'chat': {'id': 17, 'type': 'private'}, 'text': '/audit_network'}})
            self.bot.callback(make_query(pending, sender=17))
            self.bot.callback(make_query(pending, conversation=-12, kind='group'))
            read.assert_not_called()
            write.assert_not_called()
        self.assertEqual(self.api.calls, [])
        self.assertEqual(self.bot.pending, pending)

    def test_audit_reports_findings_then_offers_buttons(self):
        sample = {'firewall': {'demo_bloqueado': False, 'ufw': 'Status: inactive'}, 'auth': {'disponible': False},
                  'tcp_en_escucha': ['127.0.0.1:2121'], 'total_sockets': 1, 'demo_responde': True}
        with patch('secops.telegram_bridge.chat.snapshot', return_value=sample) as read, \
                patch('secops.telegram_bridge.chat.summarize', return_value='Hallazgo comprobado. Efecto local.') as summarize:
            self.bot.handle_message({'from': {'id': 42}, 'chat': {'id': 42, 'type': 'private'}, 'text': '/audit_network'})
        read.assert_called_once()
        summarize.assert_called_once_with(sample, token='test-gateway')
        self.assertEqual(self.bot.pending.action, 'bloquear')
        self.assertEqual(self.api.calls[-1][1]['reply_markup']['inline_keyboard'][0][0]['text'], 'Aprobar')

    def test_correct_button_applies_once_and_checks_reachability(self):
        self.bot.propose('bloquear', 'Prueba')
        query = make_query(self.bot.pending)
        wrong_message = dict(query, message=dict(query['message'], message_id=99))
        with patch('secops.telegram_bridge.chat.demo_reachable', side_effect=[True, False]), \
                patch('secops.telegram_bridge.firewall', side_effect=[{'demo_bloqueado': False}, {'demo_bloqueado': True}]) as fw:
            self.bot.callback(wrong_message)
            fw.assert_not_called()
            self.bot.callback(query)
            self.bot.callback(query)
        self.assertEqual([call.args for call in fw.call_args_list], [('estado',), ('bloquear',)])
        self.assertTrue(any(method == 'sendMessage' and 'Hardening verificado' in payload['text']
                            for method, payload in self.api.calls))

    def test_rejection_and_expiration_do_not_apply_rules(self):
        self.bot.propose('bloquear', 'Prueba')
        with patch('secops.telegram_bridge.firewall') as fw:
            rejected = make_query(self.bot.pending, action='rechazar')
            self.bot.callback(rejected)
            self.bot.callback(rejected)
            self.bot.propose('bloquear', 'Prueba vencida')
            self.bot.pending = replace(self.bot.pending, expires=0)
            self.bot.callback(make_query(self.bot.pending))
            fw.assert_not_called()

    def test_restore_requires_its_own_approval(self):
        with patch('secops.telegram_bridge.chat.demo_reachable', return_value=True), \
                patch('secops.telegram_bridge.firewall', side_effect=[{'demo_bloqueado': True}, {'demo_bloqueado': False}]) as fw:
            self.bot.handle_message({'from': {'id': 42}, 'chat': {'id': 42, 'type': 'private'}, 'text': '/restaurar'})
            self.assertEqual(fw.call_count, 1)
            self.bot.callback(make_query(self.bot.pending))
        self.assertEqual([call.args for call in fw.call_args_list], [('estado',), ('restaurar',)])


class PairingTests(unittest.TestCase):
    def test_only_matching_private_message_identifies_owner(self):
        def message(update_id, user, kind, text):
            return {'update_id': update_id, 'message': {'text': text, 'chat': {'id': user, 'type': kind},
                                                      'from': {'id': user}}}

        class API:
            def call(self, _method, **_fields):
                return [message(10, 1, 'group', '/start secops-challenge'),
                        message(11, 2, 'private', '/start incorrecto'),
                        message(12, 42, 'private', '/start secops-challenge')]

        self.assertEqual(wait_for_owner(API(), 'secops-challenge'), (42, 13))
