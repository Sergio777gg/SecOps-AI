"""Canal privado de Telegram para la auditoría y la regla local de demostración."""
from dataclasses import dataclass
import http.client
import json
import logging
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import time

from secops import chat
from secops.firewall_client import firewall


LOG = logging.getLogger('secops-telegram')
RELAY_PORT = 18443
APPROVAL_SECONDS = 300


class TelegramError(Exception):
    pass


class TelegramConnection(http.client.HTTPSConnection):
    def connect(self):
        raw = socket.create_connection(('127.0.0.1', RELAY_PORT), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


class BotAPI:
    def __init__(self, token):
        if not re.fullmatch(r'[0-9]+:[A-Za-z0-9_-]+', token):
            raise ValueError('Token de Telegram inválido.')
        self.token = token

    def call(self, method, **payload):
        connection = TelegramConnection('api.telegram.org', timeout=35)
        try:
            connection.request('POST', '/bot{}/{}'.format(self.token, method),
                               json.dumps(payload).encode('utf-8'), {'Content-Type': 'application/json'})
            response = connection.getresponse()
            if response.status != 200:
                raise TelegramError('{} devolvió HTTP {}'.format(method, response.status))
            data = json.loads(response.read(2 * 1024 * 1024))
            if not data.get('ok'):
                raise TelegramError('{} rechazó la solicitud'.format(method))
            return data['result']
        finally:
            connection.close()


@dataclass(frozen=True)
class Approval:
    action: str
    nonce: str
    message_id: int
    expires: float


class SecOpsBot:
    def __init__(self, api, operator, gateway_token):
        self.api = api
        self.operator = operator
        self.gateway_token = gateway_token
        self.pending = None

    def authorized(self, message, sender):
        conversation = message.get('chat', {})
        return (conversation.get('type') == 'private' and conversation.get('id') == self.operator
                and sender.get('id') == self.operator)

    def send(self, message, **extra):
        return self.api.call('sendMessage', chat_id=self.operator, text=message, **extra)

    def dismiss(self, approval):
        try:
            self.api.call('editMessageReplyMarkup', chat_id=self.operator, message_id=approval.message_id,
                          reply_markup={'inline_keyboard': []})
        except (OSError, TelegramError, http.client.HTTPException):
            LOG.warning('El teclado anterior ya no se pudo actualizar.')

    def cancel_pending(self):
        if self.pending:
            previous, self.pending = self.pending, None
            self.dismiss(previous)

    def propose(self, action, description):
        self.cancel_pending()
        nonce = secrets.token_urlsafe(16)
        markup = {'inline_keyboard': [[{'text': 'Aprobar', 'callback_data': 'aprobar:' + nonce},
                                      {'text': 'Rechazar', 'callback_data': 'rechazar:' + nonce}]]}
        message = self.send(description + '\nLa propuesta caduca en 5 minutos.', reply_markup=markup)
        self.pending = Approval(action, nonce, message['message_id'], time.monotonic() + APPROVAL_SECONDS)

    def audit(self):
        self.cancel_pending()
        evidence = chat.snapshot(firewall)
        self.send('Auditoría local iniciada. Consultando OpenClaw…')
        try:
            finding = chat.summarize(evidence, token=self.gateway_token)
        except (OSError, ValueError, KeyError, IndexError, TypeError):
            finding = 'OpenClaw no devolvió una selección corroborada en esta consulta.'
        status = evidence['firewall']
        auth = evidence['auth']
        ports = ', '.join(evidence['tcp_en_escucha']) or 'sin sockets publicados'
        demo = 'responde' if evidence['demo_responde'] else 'no responde'
        auth_line = ('Fallos SSH en las últimas {lineas_revisadas} líneas revisadas: '
                     '{fallos_ssh_registrados}.'.format(**auth) if auth['disponible'] else 'Resumen de autenticación no disponible.')
        self.send('\n'.join((finding, '', 'Escucha TCP ({}): {}.'.format(evidence['total_sockets'], ports),
                             'UFW informa {}.'.format(status['ufw']), auth_line,
                             'La sonda local 127.0.0.1:2121 {}.'.format(demo))))
        if evidence['demo_responde'] and status['demo_bloqueado'] is False:
            self.propose('bloquear', 'Aplicar la regla temporal de iptables al servicio de prueba 127.0.0.1:2121.')

    def handle_message(self, message):
        if not self.authorized(message, message.get('from', {})):
            return
        fields = message.get('text', '').split()
        command = fields[0].partition('@')[0] if fields else ''
        if command == '/audit_network':
            self.audit()
        elif command == '/restaurar':
            if firewall('estado')['demo_bloqueado']:
                self.propose('restaurar', 'Retirar la regla de SecOps y verificar que el servicio de prueba vuelva a responder.')
            else:
                self.send('La regla de prueba no está instalada.')
        elif command in ('/start', '/ayuda', '/help'):
            self.send('SecOps AI · Usa /audit_network para auditar la VM y /restaurar para proponer el retiro de la regla de prueba.')

    def callback(self, query):
        message = query.get('message', {})
        if not self.authorized(message, query.get('from', {})):
            return
        button, _, nonce = query.get('data', '').partition(':')
        pending = self.pending
        if (pending is None or button not in ('aprobar', 'rechazar') or nonce != pending.nonce
                or message.get('message_id') != pending.message_id or time.monotonic() > pending.expires):
            self.api.call('answerCallbackQuery', callback_query_id=query['id'], text='Propuesta vencida o ya resuelta.')
            return
        self.pending = None
        self.api.call('answerCallbackQuery', callback_query_id=query['id'], text='Confirmación recibida.')
        self.dismiss(pending)
        if button == 'rechazar':
            self.send('Propuesta rechazada. El firewall conserva su estado.')
            return

        if pending.action == 'bloquear' and (not chat.demo_reachable() or firewall('estado')['demo_bloqueado']):
            self.send('El estado cambió. Ejecuta /audit_network para revisar la situación actual.')
            return
        result = firewall(pending.action)
        reachable = chat.demo_reachable()
        if pending.action == 'bloquear' and result['demo_bloqueado'] and not reachable:
            self.send('Hardening verificado. La regla de prueba está instalada y el servicio dejó de responder.')
        elif pending.action == 'restaurar' and not result['demo_bloqueado'] and reachable:
            self.send('Restauración verificada. La regla se retiró y el servicio volvió a responder.')
        else:
            self.send('La comprobación no confirmó el resultado esperado. Consulta /audit_network.')

    def update(self, update):
        if 'message' in update:
            self.handle_message(update['message'])
        elif 'callback_query' in update:
            self.callback(update['callback_query'])


def main():
    logging.basicConfig(level=logging.INFO, format='%(levelname)s %(message)s')
    api = BotAPI(os.environ['TELEGRAM_BOT_TOKEN'])
    bot = SecOpsBot(api, int(os.environ['SECOPS_TELEGRAM_OPERATOR']), os.environ['OPENCLAW_GATEWAY_TOKEN'])
    offset_file = Path('/var/lib/secops-telegram/offset')
    offset = int(offset_file.read_text()) if offset_file.exists() else int(os.getenv('SECOPS_TELEGRAM_OFFSET', '0'))
    identity = api.call('getMe')
    api.call('setMyCommands', commands=[{'command': 'audit_network', 'description': 'Auditar la VM local'},
                                        {'command': 'restaurar', 'description': 'Solicitar retiro de la regla de prueba'},
                                        {'command': 'ayuda', 'description': 'Mostrar ayuda del laboratorio'}])
    LOG.info('Telegram activo como @%s; canal privado autorizado.', identity['username'])
    failures = 0
    while True:
        try:
            updates = api.call('getUpdates', offset=offset, timeout=20, allowed_updates=['message', 'callback_query'])
            failures = 0
            for update in updates:
                if update['update_id'] < offset:
                    continue
                offset = update['update_id'] + 1
                temporary = offset_file.with_suffix('.tmp')
                temporary.write_text(str(offset), encoding='ascii')
                temporary.replace(offset_file)
                try:
                    bot.update(update)
                except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError,
                        TelegramError, http.client.HTTPException) as error:
                    LOG.warning('No se completó una actualización (%s).', type(error).__name__)
                    try:
                        bot.send('No se completó esa operación. Puedes revisar el estado con /audit_network.')
                    except (OSError, TelegramError, http.client.HTTPException):
                        pass
        except (OSError, ValueError, TelegramError, http.client.HTTPException) as error:
            failures += 1
            if failures == 1:
                LOG.warning('Conexión con Telegram pendiente (%s).', type(error).__name__)
            time.sleep(min(30, failures * 3))


if __name__ == '__main__':
    main()
