# Diagnóstico operativo

Ejecuta `sh deploy/comprobar-entorno.sh` desde el repositorio en Ubuntu como `mininet`, con el túnel SSH de Windows abierto. La comprobación lee el estado de las unidades de systemd, verifica el acceso al chat y al catálogo de Ollama, consulta el estado de la regla y ejecuta la sonda local. El código de salida distinto de cero indica la primera comprobación que falló.

| Comprobación | Estado esperado |
| --- | --- |
| `secops-demo`, `secops-web`, `secops-openclaw` y `secops-firewall.socket` | `active` |
| `http://127.0.0.1:18790/` | Respuesta HTTP del chat desde Ubuntu |
| `http://127.0.0.1:11434/api/tags` | El catálogo contiene `qwen3.5:2b-q4_K_M` |
| `/usr/local/sbin/secops-firewall estado` | `demo_bloqueado` en `false` para el estado inicial |
| `http://127.0.0.1:2121/health` | Respuesta `SECOPS_AI_DEMO_V1` en el estado inicial |

Si la regla figura instalada, una solicitud `/restaurar` aprobada devuelve el servicio HTTP a su estado inicial. Consulta el diario del chat con `sudo journalctl -u secops-web -n 40 --no-pager`. [Arquitectura y controles](ARQUITECTURA.md), [instalación](INSTALACION.md).
