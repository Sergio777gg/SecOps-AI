#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

if [ ! -s /etc/secops/gateway.env ]; then
    printf 'Instala primero la configuración local de OpenClaw.\n' >&2
    exit 1
fi
if ! id secops-telegram >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin secops-telegram
fi
install -d -m 755 /opt/secops/secops
install -m 644 secops/chat.py secops/firewall_client.py secops/telegram_bridge.py secops/pair_telegram.py /opt/secops/secops/
install -m 755 secops/chat.py /usr/local/bin/secops-chat
rm -f /etc/sudoers.d/secops-telegram
install -m 644 deploy/secops-telegram.service /etc/systemd/system/
sh deploy/install-firewall-channel.sh
