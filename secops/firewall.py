#!/usr/bin/python3
"""Aplica o revierte únicamente la regla del servicio de demostración."""
import json
import os
import socket
import struct
import subprocess
import sys
from collections import deque


IPTABLES = '/usr/sbin/iptables'
RULE = ['-i', 'lo', '-s', '127.0.0.1/32', '-d', '127.0.0.1/32', '-p', 'tcp',
        '--dport', '2121', '-m', 'comment', '--comment', 'secops-ai-demo',
        '-j', 'REJECT', '--reject-with', 'tcp-reset']


def iptables(action, *position):
    return subprocess.run([IPTABLES, '-w', '3', action, 'INPUT', *position, *RULE],
                          capture_output=True, text=True, timeout=8, env=dict(os.environ, LC_ALL='C'))


def blocked():
    result = iptables('-C')
    if result.returncode == 1 and any(message in result.stderr for message in (
            'Bad rule', 'No chain/target/match by that name')):
        subprocess.run([IPTABLES, '-w', '3', '-S', 'INPUT'], stdout=subprocess.DEVNULL,
                       timeout=8, check=True)
        return False
    result.check_returncode()
    return True


def auth_summary():
    try:
        with open('/var/log/auth.log', encoding='utf-8', errors='replace') as stream:
            records = deque(stream, maxlen=200)
    except OSError:
        return {'disponible': False}
    return {'disponible': True, 'lineas_revisadas': len(records),
            'fallos_ssh_registrados': sum('sshd' in row and 'Failed password' in row for row in records)}


def operation(action):
    if action not in ('estado', 'bloquear', 'restaurar'):
        raise ValueError('Operación de firewall fuera del alcance de SecOps.')
    if action == 'bloquear' and not blocked():
        iptables('-I', '1').check_returncode()
    if action == 'restaurar' and blocked():
        iptables('-D').check_returncode()
    status = subprocess.run(['/usr/sbin/ufw', 'status'], capture_output=True, text=True, timeout=8)
    state = {'demo_bloqueado': blocked(),
             'ufw': status.stdout.splitlines()[0] if status.returncode == 0 and status.stdout else 'no disponible'}
    if action == 'estado':
        state['auth'] = auth_summary()
    return state


def socket_action():
    import pwd

    with socket.fromfd(0, socket.AF_UNIX, socket.SOCK_STREAM) as peer:
        credentials = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
        _, uid, _ = struct.unpack('3i', credentials)
    for name in ('secops-web', 'secops-telegram'):
        try:
            if pwd.getpwnam(name).pw_uid == uid:
                return sys.stdin.buffer.readline(32).decode('ascii').rstrip('\n')
        except KeyError:
            continue
    raise ValueError('Remitente local fuera del alcance de SecOps.')


def main():
    if os.geteuid() or len(sys.argv) != 2:
        raise SystemExit('Uso como root: secops-firewall estado|bloquear|restaurar')
    action = socket_action() if sys.argv[1] == '--socket' else sys.argv[1]
    print(json.dumps(operation(action)))


if __name__ == '__main__':
    main()
