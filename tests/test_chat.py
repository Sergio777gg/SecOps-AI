import contextlib
import io
import unittest
from unittest.mock import patch

from secops.chat import Chat, findings, summarize, verified_choice
from secops.firewall import RULE


class ApprovalTests(unittest.TestCase):
    def test_valid_only_once_and_verifies(self):
        chat = Chat()
        audit = {'demo_responde': True, 'firewall': {'demo_bloqueado': False}}
        with patch('secops.chat.snapshot', return_value=audit), \
                patch('secops.chat.summarize', return_value='Resumen de prueba'), \
                patch('secops.chat.demo_reachable', side_effect=[True, False]), \
                patch('secops.chat.firewall', side_effect=[{'demo_bloqueado': False}, {'demo_bloqueado': True}]) as fw, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            chat.handle('/aprobar sin-solicitud')
            chat.handle('/audit_network')
            code = chat.pending[0]
            chat.handle('/aprobar incorrecto')
            fw.assert_not_called()
            chat.handle('/aprobar ' + code)
            chat.handle('/aprobar ' + code)
            self.assertEqual([call.args[0] for call in fw.call_args_list], ['estado', 'bloquear'])
            self.assertIn('Hardening verificado', output.getvalue())

    def test_rejected_and_expired_requests_never_write(self):
        chat = Chat()
        with patch('secops.chat.firewall') as fw, contextlib.redirect_stdout(io.StringIO()):
            chat.pending = ('123456', float('inf'))
            chat.handle('/rechazar 123456')
            chat.handle('/aprobar 123456')
            chat.pending = ('654321', 0)
            chat.handle('/aprobar 654321')
            fw.assert_not_called()

    def test_rule_is_limited_to_the_demo(self):
        self.assertEqual(RULE[:10], ['-i', 'lo', '-s', '127.0.0.1/32', '-d', '127.0.0.1/32',
                                    '-p', 'tcp', '--dport', '2121'])

    def test_findings_only_include_observed_evidence(self):
        report = {'tcp_en_escucha': ['127.0.0.1:22', '127.0.0.1:2121'],
                  'firewall': {'ufw': 'Status: active'}, 'demo_responde': True}
        self.assertEqual(set(findings(report)), {'GENERAL', 'DEMO'})
        report['tcp_en_escucha'].append('0.0.0.0:22')
        report['firewall']['ufw'] = 'Status: inactive'
        self.assertEqual(set(findings(report)), {'GENERAL', 'DEMO', 'SSH', 'UFW'})

    def test_model_prose_cannot_become_a_finding(self):
        supported = {'DEMO': 'El servicio de demostración responde.', 'SSH': 'Puerto 22 en escucha.'}
        self.assertEqual(verified_choice('**DEMO** permite demostrar los cambios en un FTP inseguro.', supported), supported['DEMO'])
        self.assertEqual(verified_choice('Vi SSH en el informe.\n**Answer:** DEMO', supported), supported['DEMO'])
        with self.assertRaises(ValueError):
            verified_choice('SSH o DEMO', supported)
        with self.assertRaises(ValueError):
            verified_choice('UFW', supported)

    def test_ambiguous_model_selection_gets_one_short_retry(self):
        report = {'tcp_en_escucha': ['127.0.0.1:2121'], 'firewall': {'ufw': 'Status: inactive'}, 'demo_responde': True}
        with patch('secops.chat.request_finding', side_effect=['UFW o DEMO', 'DEMO']) as model:
            self.assertEqual(summarize(report, token='test'), findings(report)['DEMO'])
        self.assertEqual([call.args[3] for call in model.call_args_list], [100, 30])

    def test_demo_port_identifies_only_the_locally_verified_candidate(self):
        report = {'tcp_en_escucha': ['127.0.0.1:2121'], 'firewall': {'ufw': 'Status: inactive'}, 'demo_responde': True}
        with patch('secops.chat.request_finding', side_effect=['UFW o DEMO', 'Revisar el puerto 2121.']):
            self.assertEqual(summarize(report, token='test'), findings(report)['DEMO'])


if __name__ == '__main__':
    unittest.main()
