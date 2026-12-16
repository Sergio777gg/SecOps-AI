"""Cliente local del servicio que administra la regla de demostración."""
import json
import socket


def firewall(action):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
        peer.settimeout(15)
        peer.connect('/run/secops-firewall.sock')
        peer.sendall((action + '\n').encode('ascii'))
        with peer.makefile('rb') as response:
            return json.loads(response.readline(2048))
