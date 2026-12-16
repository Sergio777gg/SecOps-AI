"""Empareja un bot dedicado de Telegram con una sola cuenta por chat privado."""
import argparse
import getpass
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

from secops.telegram_bridge import BotAPI, TelegramError


CONFIG = Path('/etc/secops/telegram.env')


def wait_for_owner(api, challenge, timeout=180):
    end = time.monotonic() + timeout
    offset = 0
    while time.monotonic() < end:
        updates = api.call('getUpdates', offset=offset, timeout=8, allowed_updates=['message'])
        for update in updates:
            update_id = update['update_id']
            message = update.get('message', {})
            room, sender = message.get('chat', {}), message.get('from', {})
            if (room.get('type') == 'private' and type(sender.get('id')) is int and sender['id'] > 0
                    and room.get('id') == sender['id'] and message.get('text', '').strip() == '/start ' + challenge):
                return sender['id'], update_id + 1
            offset = max(offset, update_id + 1)
    raise ValueError('No llegó el código desde un chat privado. Revisa el bot y prueba otra vez.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--challenge', default='secops-' + secrets.token_urlsafe(10))
    parser.add_argument('--token-stdin', action='store_true', help='Leer el token de una entrada privada sin mostrarlo')
    args = parser.parse_args()
    if os.geteuid():
        raise SystemExit('El emparejamiento escribe la configuración protegida de la VM y requiere sudo.')
    if CONFIG.exists():
        raise SystemExit('La VM ya tiene un bot configurado.')
    if not re.fullmatch(r'[A-Za-z0-9_-]{8,64}', args.challenge):
        raise SystemExit('Código de emparejamiento inválido.')

    token = (sys.stdin.readline() if args.token_stdin else getpass.getpass('Token de BotFather: ')).strip()
    api = BotAPI(token)
    identity = api.call('getMe')
    if api.call('getWebhookInfo').get('url'):
        raise SystemExit('Este bot ya tiene un webhook. Usa un bot dedicado a SecOps AI.')
    print('En el chat privado con @{}, envía /start {}'.format(identity['username'], args.challenge), flush=True)
    owner, offset = wait_for_owner(api, args.challenge)

    os.umask(0o077)
    with CONFIG.open('x', encoding='ascii') as stream:
        stream.write('TELEGRAM_BOT_TOKEN={}\nSECOPS_TELEGRAM_OPERATOR={}\nSECOPS_TELEGRAM_OFFSET={}\n'.format(
            token, owner, offset))
    subprocess.run(['/usr/bin/systemctl', 'enable', '--now', 'secops-telegram.service'], check=True)
    print('Cuenta vinculada. Envía /audit_network a @{}.'.format(identity['username']), flush=True)


if __name__ == '__main__':
    try:
        main()
    except (OSError, TelegramError, ValueError) as error:
        raise SystemExit('No se completó el emparejamiento ({})'.format(type(error).__name__)) from None
