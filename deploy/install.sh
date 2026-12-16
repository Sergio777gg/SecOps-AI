#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

if ! id secops-agent >/dev/null 2>&1; then
    useradd --system --create-home --home-dir /var/lib/secops-agent --shell /usr/sbin/nologin secops-agent
fi
install -d -m 750 -o root -g mininet /etc/secops
install -d -m 700 -o secops-agent -g secops-agent /var/lib/secops-agent/.openclaw
install -d -m 755 /opt/secops/secops /opt/secops/workspace
install -m 644 secops/servicio_demo.py /opt/secops/secops/
install -m 755 secops/chat.py /usr/local/bin/secops-chat
install -m 755 secops/firewall.py /usr/local/sbin/secops-firewall
install -m 644 openclaw/AGENTS.md openclaw/TOOLS.md /opt/secops/workspace/
install -m 600 -o secops-agent -g secops-agent openclaw/openclaw.json /var/lib/secops-agent/.openclaw/

umask 077
if [ ! -s /etc/secops/chat.token ]; then
    openssl rand -hex 32 > /etc/secops/chat.token
fi
chgrp mininet /etc/secops/chat.token
chmod 640 /etc/secops/chat.token
printf 'OPENCLAW_GATEWAY_TOKEN=%s\n' "$(cat /etc/secops/chat.token)" > /etc/secops/gateway.env
chmod 600 /etc/secops/gateway.env

visudo -cf deploy/secops-sudoers
install -m 440 deploy/secops-sudoers /etc/sudoers.d/secops-ai
install -m 644 deploy/secops-demo.service deploy/secops-openclaw.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now secops-demo.service

if [ -x /opt/secops/runtime/openclaw/bin/openclaw ]; then
    systemctl enable --now secops-openclaw.service
fi
