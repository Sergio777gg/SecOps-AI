#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

if [ ! -s /etc/secops/gateway.env ]; then
    printf 'Instala primero la configuración local de OpenClaw.\n' >&2
    exit 1
fi
if ! id secops-web >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin secops-web
fi
install -d -m 755 /opt/secops/secops /opt/secops/web
install -m 644 secops/chat.py secops/firewall_client.py secops/network_audit.py secops/web_chat.py /opt/secops/secops/
install -m 644 web/index.html web/app.js web/app.css /opt/secops/web/
install -m 644 deploy/secops-web.service /etc/systemd/system/
sh deploy/install-firewall-channel.sh
systemctl enable secops-web.service
systemctl restart secops-web.service
