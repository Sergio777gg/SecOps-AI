#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

getent group secops-firewall >/dev/null || groupadd --system secops-firewall
for channel in secops-web secops-telegram; do
    if id "$channel" >/dev/null 2>&1; then
        usermod -aG secops-firewall "$channel"
    fi
done
install -m 755 secops/firewall.py /usr/local/sbin/secops-firewall
install -m 644 deploy/secops-firewall.socket deploy/secops-firewall@.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable secops-firewall.socket
systemctl restart secops-firewall.socket
