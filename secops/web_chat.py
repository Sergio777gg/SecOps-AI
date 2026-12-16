"""Chat web local para OpenClaw y la regla de demostración de SecOps."""
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import secrets
import subprocess
import threading
import time

from secops import chat, network_audit
from secops.firewall_client import firewall


PORT = 18790
HOSTS = {'127.0.0.1:{}'.format(PORT), 'localhost:{}'.format(PORT)}
STATIC = Path('/opt/secops/web')
APPROVAL_SECONDS = 300
COMMANDS = {'/audit_network', '/restaurar'}
LOG = logging.getLogger('secops-web')


@dataclass
class Session:
    csrf: str = field(default_factory=lambda: secrets.token_urlsafe(24))
    messages: list = field(default_factory=list)
    proposal: dict = None
    expires: float = 0
    revision: int = 0
    busy: str = ''

    def append(self, kind, text, **evidence):
        timestamp = datetime.now(timezone.utc).isoformat(timespec='seconds')
        self.messages.append({'kind': kind, 'text': text, 'at': timestamp, **evidence})
        del self.messages[:-30]
        self.revision += 1

    def expire(self):
        if self.proposal and time.monotonic() >= self.expires:
            self.proposal = None
            self.append('notice', 'La propuesta venció. Solicita una nueva antes de cambiar la regla.')

    def propose(self, action, title, detail):
        self.proposal = {'id': secrets.token_urlsafe(18), 'action': action, 'title': title, 'detail': detail}
        self.expires = time.monotonic() + APPROVAL_SECONDS
        self.revision += 1


class WebChat:
    def __init__(self, token):
        self.token = token
        self.lock = threading.Lock()
        self.sessions = OrderedDict()
        self.running = None

    def state(self, key):
        with self.lock:
            session = self.sessions.get(key)
            created = session is None
            if created:
                key = secrets.token_urlsafe(24)
                session = Session()
                self.sessions[key] = session
                if len(self.sessions) > 24:
                    old = next(old for old, item in self.sessions.items() if item is not self.running)
                    del self.sessions[old]
            self.sessions.move_to_end(key)
            session.expire()
            data = {'csrf': session.csrf, 'revision': session.revision, 'messages': list(session.messages),
                    'proposal': session.proposal, 'busy': session.busy}
            if session.proposal:
                data['remaining'] = max(0, round(session.expires - time.monotonic()))
            return data, key if created else None

    def submit(self, key, csrf, payload):
        with self.lock:
            session = self.sessions.get(key)
            if not session or not secrets.compare_digest(session.csrf.encode(), csrf.encode()):
                return 403, 'Actualiza la página para abrir una sesión local.'
            session.expire()
            if self.running is not None:
                return 409, 'Espera a que termine la operación en curso.'
            if set(payload) == {'command'} and isinstance(payload['command'], str) and payload['command'] in COMMANDS:
                operation = payload['command']
                session.proposal = None
                session.append('user', operation)
            elif set(payload) == {'decision', 'id'} and payload['decision'] in ('aprobar', 'rechazar'):
                if not session.proposal or payload['id'] != session.proposal['id']:
                    return 409, 'La propuesta ya venció o se resolvió.'
                operation = session.proposal['action']
                session.proposal = None
                if payload['decision'] == 'rechazar':
                    session.append('notice', 'Propuesta rechazada. El firewall conserva su estado.')
                    LOG.info('Firewall %s rechazado por la sesión web', operation)
                    return 200, None
                session.append('user', 'Aprobar cambio al firewall')
                LOG.info('Firewall %s aprobado por la sesión web', operation)
            else:
                return 400, 'Usa /audit_network o /restaurar.'
            self.running = session
            session.busy = {'/audit_network': 'Leyendo sockets, firewall y autenticación de la VM…',
                            '/restaurar': 'Consultando la regla…',
                            'bloquear': 'Aplicando y verificando la regla…',
                            'restaurar': 'Retirando y verificando la regla…'}[operation]
        threading.Thread(target=self.run, args=(session, operation), daemon=True).start()
        return 202, None

    def run(self, session, operation):
        try:
            if operation == '/audit_network':
                self.audit(session)
            elif operation == '/restaurar':
                present = firewall('estado')['demo_bloqueado']
                with self.lock:
                    if present:
                        session.propose('restaurar', 'Retirar la regla de prueba',
                                        'Se retirará la regla de SecOps y se comprobará que el servicio vuelva a responder.')
                    else:
                        session.append('notice', 'La regla de prueba no está instalada.')
            else:
                self.change(session, operation)
        except (OSError, KeyError, ValueError, subprocess.SubprocessError):
            LOG.exception('La operación web no se completó.')
            with self.lock:
                session.append('error', 'La operación no se completó. Ejecuta /audit_network para revisar el estado.')
        finally:
            with self.lock:
                self.running = None
                session.busy = ''
                session.revision += 1

    def audit(self, session):
        evidence = chat.snapshot(firewall)
        with self.lock:
            session.busy = 'Comprobando puertos con Nmap y leyendo la tabla de vecinos…'
            session.revision += 1
        evidence['nmap'] = network_audit.nmap_inventory(evidence['tcp_en_escucha'])
        evidence['subred'] = network_audit.passive_subnet()
        evidence['avisos_ubuntu'] = network_audit.advisory_inventory()
        with self.lock:
            session.busy = 'Priorizando hallazgos con OpenClaw…'
            session.revision += 1
        try:
            finding = chat.summarize(evidence, token=self.token)
            author = 'Hallazgo priorizado por OpenClaw'
        except (OSError, ValueError, KeyError, IndexError, TypeError) as error:
            LOG.warning('OpenClaw no devolvió una selección corroborada (%s)', type(error).__name__)
            finding = 'OpenClaw no seleccionó un hallazgo corroborado. La evidencia local está disponible.'
            author = 'Auditoría local'
        LOG.info('Auditoría: Nmap=%s puertos=%d vecinos=%d paquetes_pendientes=%d resumen=%s',
                 evidence['nmap']['estado'], len(evidence['nmap']['puertos']), len(evidence['subred']['vecinos']),
                 sum(item['estado'] == 'pendiente' for item in evidence['avisos_ubuntu']['paquetes']), author)
        with self.lock:
            session.append('audit', finding, title=author, evidence=evidence)
            if evidence['demo_responde'] and evidence['firewall']['demo_bloqueado'] is False:
                session.propose('bloquear', 'Bloquear el servicio de prueba',
                                'La regla temporal se aplicará a 127.0.0.1:2121 y se verificará con una sonda local.')

    def change(self, session, operation):
        before = firewall('estado')['demo_bloqueado']
        reachable_before = chat.demo_reachable()
        blocking = operation == 'bloquear'
        if before is None or before == blocking or (blocking and not reachable_before):
            LOG.info('Firewall %s omitido por cambio de estado', operation)
            with self.lock:
                session.append('notice', 'El estado cambió desde la auditoría. Ejecuta /audit_network de nuevo.')
            return
        after = firewall(operation)['demo_bloqueado']
        reachable_after = chat.demo_reachable()
        verified = after is blocking and reachable_after is not blocking
        if not verified:
            message = 'La comprobación no confirmó el resultado esperado. Ejecuta /audit_network para revisar el estado.'
        elif blocking:
            message = 'Hardening verificado. La regla está instalada y el servicio de prueba dejó de responder.'
        else:
            message = 'Restauración verificada. La regla se retiró y el servicio volvió a responder.'
        proof = {'objetivo': '127.0.0.1:2121', 'operacion': operation, 'verificado': verified,
                 'antes': {'regla': before, 'responde': reachable_before},
                 'despues': {'regla': after, 'responde': reachable_after}}
        LOG.info('Firewall %s evidencia=%s', operation, json.dumps(proof, ensure_ascii=False))
        with self.lock:
            session.append('notice', message, change=proof)


class Handler(BaseHTTPRequestHandler):
    def send_body(self, status, body, content_type, cookie=None):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy', "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        if cookie:
            self.send_header('Set-Cookie', 'secops={}; Path=/; HttpOnly; SameSite=Strict'.format(cookie))
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, data, cookie=None):
        self.send_body(status, json.dumps(data, ensure_ascii=False).encode(), 'application/json; charset=utf-8', cookie)

    def key(self):
        try:
            item = SimpleCookie(self.headers.get('Cookie', '')).get('secops')
            return item.value if item else None
        except CookieError:
            return None

    def do_GET(self):
        if self.headers.get('Host') not in HOSTS:
            self.send_json(403, {'error': 'Abre el chat desde el túnel local.'})
            return
        files = {'/': ('index.html', 'text/html'), '/app.css': ('app.css', 'text/css'),
                 '/app.js': ('app.js', 'text/javascript')}
        if self.path == '/api/state':
            state, key = self.server.chat.state(self.key())
            self.send_json(200, state, key)
        elif self.path in files:
            name, content_type = files[self.path]
            self.send_body(200, (STATIC / name).read_bytes(), content_type + '; charset=utf-8')
        else:
            self.send_json(404, {'error': 'Ruta no disponible.'})

    def do_POST(self):
        host = self.headers.get('Host')
        if host not in HOSTS or self.headers.get('Origin') != 'http://' + host:
            self.send_json(403, {'error': 'Origen fuera del chat local.'})
            return
        if self.path != '/api/chat':
            self.send_json(404, {'error': 'Ruta no disponible.'})
            return
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= 2048 or self.headers.get_content_type() != 'application/json':
                raise ValueError('Cuerpo inválido')
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict):
                raise ValueError('Cuerpo inválido')
        except (ValueError, OSError):
            self.send_json(400, {'error': 'Solicitud inválida.'})
            return
        status, error = self.server.chat.submit(self.key(), self.headers.get('X-SecOps-CSRF', ''), payload)
        self.send_json(status, {'error': error} if error else {'ok': True})

    def log_message(self, *_):
        pass


def main():
    logging.basicConfig(level=logging.INFO)
    with ThreadingHTTPServer(('127.0.0.1', PORT), Handler) as server:
        server.chat = WebChat(os.environ['OPENCLAW_GATEWAY_TOKEN'])
        LOG.info('Chat local disponible en http://127.0.0.1:%d', PORT)
        server.serve_forever()


if __name__ == '__main__':
    main()
