# Arquitectura y controles de acceso

| Componente | Función | Ubicación |
| --- | --- | --- |
| Chat web | Recoge evidencia y gestiona las solicitudes por sesión. | Ubuntu, `127.0.0.1:18790` |
| OpenClaw | Prioriza un hallazgo del conjunto de opciones comprobadas. | Ubuntu, `127.0.0.1:18789` |
| Ollama | Ejecuta `qwen3.5:2b-q4_K_M`. | Windows, puerto `11434`, accesible en Ubuntu mediante SSH |
| Servicio de firewall | Consulta el estado e instala o retira una regla fija. | Ubuntu, `/run/secops-firewall.sock` |
| Servicio HTTP de prueba | Responde a la sonda usada para comprobar el filtrado. | Ubuntu, `127.0.0.1:2121/health` |

## Recolección de evidencia

El backend usa `ss` para enumerar sockets TCP. Nmap comprueba esos puertos mediante conexiones TCP a `127.0.0.1`. `ip` consulta la tabla de vecinos de `192.168.56.0/24`. Las filas corresponden a equipos aprendidos por la VM. El servicio de firewall devuelve el estado de UFW, la presencia de la regla fija y, si está disponible, el conteo de fallos SSH del registro de autenticación. [Lectores del sistema](../secops/network_audit.py), [herramientas y permisos](../openclaw/TOOLS.md).

La revisión de paquetes compara las versiones instaladas con las correcciones publicadas para Ubuntu 20.04. Los resultados incluyen el aviso y los identificadores CVE asociados. [OpenSSH](https://ubuntu.com/security/notices/USN-7457-1), [OpenSSL](https://ubuntu.com/security/notices/USN-7278-1), [sudo](https://ubuntu.com/security/notices/USN-4705-1).

## Operaciones del chat

| Acción | Comportamiento |
| --- | --- |
| `/audit_network` | Recoge evidencia, solicita la priorización a OpenClaw y propone el bloqueo si el servicio HTTP responde y la regla está ausente. |
| **Rechazar** | Consume la solicitud sin escribir en el firewall. |
| **Aprobar** | Consume la solicitud y pide al servicio de firewall ejecutar la operación asociada. |
| `/restaurar` | Genera una aprobación independiente para retirar la regla si está instalada. |

El backend serializa la evidencia en JSON, comprueba la selección de OpenClaw frente a las opciones admitidas y muestra una observación basada en los datos del sistema. Si la selección falla, el chat sigue entregando la auditoría local. [Tratamiento de hallazgos](../secops/chat.py).

## Permisos y comprobación

OpenClaw usa un usuario de servicio y tiene denegada la ejecución de herramientas. El chat valida el origen HTTP, la sesión, su token y el identificador de la propuesta. Cada solicitud expira a los 300 segundos y se consume una sola vez. El socket comprueba la identidad del proceso que solicita el cambio y restringe la escritura a la regla de iptables del puerto `2121` en loopback. [Configuración de OpenClaw](../openclaw/openclaw.json), [sesiones y aprobaciones](../secops/web_chat.py), [servicio de firewall](../secops/firewall.py).

La bitácora registra el estado de la regla y el resultado de la sonda HTTP antes y después de una operación aprobada. El diario de systemd conserva el registro de las operaciones del chat. [Instalación y diagnóstico](INSTALACION.md#comprobar-el-entorno).
