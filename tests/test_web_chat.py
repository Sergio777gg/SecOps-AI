from types import SimpleNamespace
import unittest
from unittest.mock import patch

from secops.web_chat import WebChat


class WebApprovalTests(unittest.TestCase):
    def setUp(self):
        self.app = WebChat('gateway-test')
        self.state, self.key = self.app.state(None)
        self.evidence = {'demo_responde': True, 'firewall': {'demo_bloqueado': False}, 'tcp_en_escucha': []}
        worker = patch('secops.web_chat.threading.Thread', side_effect=lambda target, args, daemon:
                       SimpleNamespace(start=lambda: target(*args)))
        snapshot = patch('secops.web_chat.chat.snapshot', return_value=self.evidence)
        model = patch('secops.web_chat.chat.summarize', return_value='Hallazgo confirmado.')
        network = patch('secops.web_chat.network_audit')
        for setup in (worker, snapshot, model):
            setup.start()
            self.addCleanup(setup.stop)
        readers = network.start()
        self.addCleanup(network.stop)
        readers.nmap_inventory.return_value = {'estado': 'completo', 'puertos': []}
        readers.passive_subnet.return_value = {'vecinos': []}
        readers.advisory_inventory.return_value = {'paquetes': []}

    def submit(self, **payload):
        return self.app.submit(self.key, self.state['csrf'], payload)[0]

    def proposal(self):
        self.assertEqual(self.submit(command='/audit_network'), 202)
        return self.app.state(self.key)[0]['proposal']['id']

    def test_wrong_session_and_csrf_cannot_approve(self):
        approval = self.proposal()
        state, second_browser = self.app.state(None)
        with patch('secops.web_chat.firewall') as writer:
            self.assertEqual(self.app.submit(second_browser, state['csrf'], {'decision': 'aprobar', 'id': approval})[0], 409)
            self.assertEqual(self.app.submit(self.key, 'wrong', {'decision': 'aprobar', 'id': approval})[0], 403)
        writer.assert_not_called()

    def test_rejected_and_expired_requests_leave_firewall_unchanged(self):
        approval = self.proposal()
        with patch('secops.web_chat.firewall') as writer:
            self.assertEqual(self.submit(decision='rechazar', id=approval), 200)
            self.assertEqual(self.submit(decision='aprobar', id=approval), 409)
            approval = self.proposal()
            self.app.sessions[self.key].expires = 0
            self.assertEqual(self.submit(decision='aprobar', id=approval), 409)
        writer.assert_not_called()

    def test_approval_is_used_once_and_restore_requires_new_approval(self):
        approval = self.proposal()
        with patch('secops.web_chat.chat.demo_reachable', side_effect=[True, False, False, True]), \
                patch('secops.web_chat.firewall', side_effect=[{'demo_bloqueado': state} for state in
                      [False, True, True, True, False]]) as operations:
            self.assertEqual(self.submit(decision='aprobar', id=approval), 202)
            block = self.app.state(self.key)[0]['messages'][-1]
            self.assertEqual(block['change']['antes'], {'regla': False, 'responde': True})
            self.assertEqual(block['change']['despues'], {'regla': True, 'responde': False})
            self.assertEqual(self.submit(decision='aprobar', id=approval), 409)
            self.assertEqual(self.submit(command='/restaurar'), 202)
            restore = self.app.state(self.key)[0]['proposal']['id']
            self.assertEqual([call.args[0] for call in operations.call_args_list], ['estado', 'bloquear', 'estado'])
            self.assertEqual(self.submit(decision='aprobar', id=restore), 202)
        self.assertEqual(operations.call_args_list[-1].args, ('restaurar',))
        restored = self.app.state(self.key)[0]['messages'][-1]
        self.assertTrue(restored['text'].startswith('Restauración verificada'))
        self.assertEqual(restored['change']['antes'], block['change']['despues'])
        self.assertEqual(restored['change']['despues'], block['change']['antes'])
        self.assertTrue(restored['at'])
