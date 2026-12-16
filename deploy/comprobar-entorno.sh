#!/bin/sh
set -eu

for unit in secops-demo.service secops-openclaw.service secops-web.service secops-firewall.socket; do
    if ! systemctl is-active --quiet "$unit"; then
        printf 'Servicio pendiente de iniciar: %s\n' "$unit" >&2
        exit 1
    fi
    printf '%s activo\n' "$unit"
done

python3 - <<'PY'
import json
import subprocess
import sys
from urllib.request import ProxyHandler, build_opener

http = build_opener(ProxyHandler({}))
try:
    with http.open("http://127.0.0.1:18790/", timeout=5):
        print("El chat web responde en Ubuntu")
    with http.open("http://127.0.0.1:11434/api/tags", timeout=5) as response:
        names = {row.get("name") for row in json.load(response)["models"]}
    if "qwen3.5:2b-q4_K_M" not in names:
        sys.exit("El catálogo de Ollama no muestra el modelo de SecOps.")
    print("Ollama responde desde Ubuntu y tiene el modelo de SecOps")

    state = subprocess.check_output(["sudo", "-n", "/usr/local/sbin/secops-firewall", "estado"], timeout=15)
    if json.loads(state)["demo_bloqueado"] is not False:
        sys.exit("La regla de prueba está instalada. Usa /restaurar y aprueba en el chat.")
    print("La regla de prueba está ausente")

    with http.open("http://127.0.0.1:2121/health", timeout=5) as response:
        if response.read(128) != b"SECOPS_AI_DEMO_V1\n":
            sys.exit("La sonda HTTP devolvió una respuesta inesperada.")
except (OSError, ValueError, subprocess.SubprocessError) as error:
    sys.exit("Falló la comprobación de la demo: {}".format(error))

print("La sonda HTTP del servicio de prueba responde")
PY
