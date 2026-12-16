#!/usr/bin/python3
"""Simulador local del flujo de Telegram de SecOps AI."""
import ipaddress
import json
from pathlib import Path
import re
import secrets
import subprocess
import time
from urllib.error import URLError
from urllib.request import ProxyHandler, Request, build_opener


DEMO_URL = 'http://127.0.0.1:2121/health'
OPENCLAW_URL = 'http://127.0.0.1:18789/v1/chat/completions'
OPERATOR_TOKEN = Path('/etc/secops/chat.token')
HTTP = build_opener(ProxyHandler({}))


def demo_reachable():
    try:
        with HTTP.open(DEMO_URL, timeout=2) as response:
            return response.read(128) == b'SECOPS_AI_DEMO_V1\n'
    except (OSError, URLError):
        return False


def firewall(action):
    prefix = ['/usr/bin/sudo', '-n'] if action == 'estado' else ['/usr/bin/sudo']
    result = subprocess.run([*prefix, '/usr/local/sbin/secops-firewall', action],
                            stdout=subprocess.PIPE, text=True, timeout=45, check=True)
    return json.loads(result.stdout)


def snapshot(read_firewall=firewall):
    output = subprocess.check_output(['/usr/bin/ss', '-H', '-ltn'], text=True, timeout=6)
    sockets = sorted({row.split()[3] for row in output.splitlines() if len(row.split()) >= 5})
    try:
        status = read_firewall('estado')
    except (subprocess.SubprocessError, OSError, ValueError):
        status = {'demo_bloqueado': None, 'ufw': 'no disponible'}
    return {'tcp_en_escucha': sockets[:40], 'total_sockets': len(sockets), 'firewall': status,
            'auth': status.pop('auth', {'disponible': False}), 'demo_responde': demo_reachable()}


def non_loopback_ssh(addresses):
    for entry in addresses:
        address, _, port = entry.rpartition(':')
        if port != '22':
            continue
        if address == '*':
            return True
        try:
            if not ipaddress.ip_address(address.strip('[]').split('%', 1)[0]).is_loopback:
                return True
        except ValueError:
            continue
    return False


def findings(audit):
    supported = {'GENERAL': 'Revisar los datos de la auditoría local.'}
    packages = [item['nombre'] for item in audit.get('avisos_ubuntu', {}).get('paquetes', [])
                if item['estado'] == 'pendiente']
    if packages:
        supported['PAQUETES'] = ('Ubuntu publica correcciones para las versiones instaladas de {}.'
                                 .format(', '.join(packages)))
    if non_loopback_ssh(audit['tcp_en_escucha']):
        supported['SSH'] = 'TCP 22 está en escucha fuera de loopback. Conviene revisar su alcance previsto.'
    if audit['firewall']['ufw'].casefold() == 'status: inactive':
        supported['UFW'] = 'UFW informa que está inactivo. Esto por sí solo no describe otras reglas del sistema.'
    if audit['demo_responde'] and '127.0.0.1:2121' in audit['tcp_en_escucha']:
        supported['DEMO'] = 'El servicio HTTP de demostración responde en el puerto 2121 de loopback.'
    return supported


def verified_choice(message, supported):
    if isinstance(message, str) and message.strip():
        cleaned = message.upper().replace('*', '').replace('`', '').strip()
        final = re.fullmatch(r'(?:(?:ANSWER|RESPUESTA|C[ÓO]DIGO)\s*:\s*)?([A-Z]+)\.?',
                             cleaned.splitlines()[-1].strip())
        if final and final[1] in supported:
            return supported[final[1]]
        codes = set(re.findall(r'\b[A-Z]+\b', cleaned)) & supported.keys()
        if len(codes) == 1:
            return supported[codes.pop()]
    raise ValueError('La selección de OpenClaw no corresponde a un hallazgo verificable.')


def request_finding(token, prompt, evidence, timeout):
    body = json.dumps({'model': 'openclaw:main', 'stream': False,
                       'messages': [{'role': 'system', 'content': prompt},
                                    {'role': 'user', 'content': prompt + '\n\n' + evidence}]}).encode()
    request = Request(OPENCLAW_URL, data=body, headers={'Authorization': 'Bearer ' + token,
                                                      'Content-Type': 'application/json'})
    with HTTP.open(request, timeout=timeout) as response:
        return json.load(response)['choices'][0]['message']['content']


def summarize(audit, token=None):
    if token is None:
        token = OPERATOR_TOKEN.read_text(encoding='ascii').strip()
    supported = findings(audit)
    prompt = ('Lee opciones_verificadas y termina tu respuesta con el código elegido en una línea. '
              'Prefiere PAQUETES si está entre las opciones. Formato de ejemplo: RESPUESTA: DEMO')
    evidence = json.dumps({'opciones_verificadas': supported, 'inventario': audit})
    message = request_finding(token, prompt, evidence, 100)
    try:
        return verified_choice(message, supported)
    except ValueError:
        # Pedir que confirme un solo hallazgo comprobado evita reinterpretar todo el inventario.
        code = next(item for item in ('PAQUETES', 'DEMO', 'SSH', 'UFW', 'GENERAL') if item in supported)
        candidate = {code: supported[code]}
        retry = request_finding(token, 'Confirma el único hallazgo en opciones_verificadas. '
                                'Termina tu respuesta con el código {} en una línea.'.format(code),
                                json.dumps({'opciones_verificadas': candidate}), 30)
        if code == 'DEMO' and isinstance(retry, str) and re.search(r'(?<!\d)2121(?!\d)', retry):
            # El puerto identifica inequívocamente este candidato; el texto mostrado viene de la sonda local.
            return candidate[code]
        return verified_choice(retry, candidate)


class Chat:
    def __init__(self):
        self.pending = None

    def handle(self, message):
        if message == '/audit_network':
            self.pending = None
            audit = snapshot()
            print(json.dumps(audit, ensure_ascii=False, indent=2))
            try:
                print(summarize(audit))
            except (OSError, ValueError, KeyError, IndexError, TypeError) as error:
                print('Resumen del modelo pendiente ({})'.format(type(error).__name__))
            if audit['demo_responde'] and audit['firewall']['demo_bloqueado'] is False:
                code = secrets.token_hex(3)
                self.pending = (code, time.monotonic() + 300)
                print('Propuesta: bloquear el servicio local de demostración 127.0.0.1:2121.')
                print('Simulación de botones: /aprobar {}  |  /rechazar {}'.format(code, code))
            return
        command, _, code = message.partition(' ')
        if command in ('/aprobar', '/rechazar'):
            if self.pending is None or code != self.pending[0] or time.monotonic() > self.pending[1]:
                print('La confirmación no coincide o ya expiró.')
                return
            self.pending = None
            if command == '/rechazar':
                print('Propuesta rechazada. El firewall conserva su estado.')
                return
            if not demo_reachable() or firewall('estado')['demo_bloqueado']:
                print('Cambió el estado del servicio. Ejecuta /audit_network de nuevo.')
                return
            applied = firewall('bloquear')
            if applied['demo_bloqueado'] and not demo_reachable():
                print('Hardening verificado: la regla existe y la conexión de prueba está bloqueada.')
            else:
                print('No se pudo verificar la protección. Revisa el estado o usa /restaurar.')
        elif message == '/restaurar':
            self.pending = None
            restored = firewall('restaurar')
            confirmed = not restored['demo_bloqueado'] and demo_reachable()
            print('Restauración verificada.' if confirmed else 'Restauración sin verificar.')
        else:
            print('Comandos: /audit_network, /aprobar ID, /rechazar ID, /restaurar, /salir')


def main():
    chat = Chat()
    print('Telegram simulado · SecOps AI · escribe /audit_network')
    while True:
        try:
            message = input('tú > ').strip()
            if message == '/salir':
                break
            chat.handle(message)
        except (EOFError, KeyboardInterrupt):
            break
        except (subprocess.SubprocessError, OSError, ValueError) as error:
            print('La operación no se completó ({})'.format(type(error).__name__))


if __name__ == '__main__':
    main()
