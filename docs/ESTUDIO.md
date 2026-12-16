# Guía de estudio y sustentación

SecOps AI implementa la opción 2 del microproyecto. La demostración usa un chat web local que conserva el flujo de comando, propuesta y botones de aprobación. El enunciado entregado en el curso describe el flujo original en las páginas 3 y 4.

## Arquitectura

```mermaid
flowchart LR
    B[Navegador en Windows] -->|Túnel SSH| W[Chat web en Ubuntu]
    W -->|Auditoría de lectura| A[Lectores locales]
    A --> N[ss, Nmap, ip y dpkg]
    W -->|Evidencia y opciones| O[OpenClaw en Ubuntu]
    O -->|Túnel SSH| Q[Ollama y Qwen en Windows]
    W -->|Cambio aprobado| F[Servicio de firewall]
    A -->|Estado y autenticación| F
    F --> I[Regla iptables del servicio de prueba]
    W -->|Sonda HTTP| D[Servicio de prueba 127.0.0.1:2121]
```

`/audit_network` recoge evidencia de la propia VM. `ss` enumera sockets TCP, Nmap comprueba el estado de esos puertos en loopback, `ip` consulta los vecinos que conoce el sistema, y `dpkg` compara revisiones instaladas con avisos de Ubuntu. El backend añade el estado de UFW, la presencia de la regla de prueba y el conteo disponible de fallos SSH. OpenClaw recibe la evidencia y prioriza un hallazgo de entre las opciones comprobadas. La aplicación valida la elección antes de mostrarla.

El cambio de firewall requiere una aprobación de un solo uso, ligada a la sesión web y con un plazo de cinco minutos. El backend usa un socket Unix para pedir el cambio fijo al servicio de firewall. La regla se limita a `127.0.0.1:2121` y la bitácora muestra el resultado de una sonda HTTP antes y después. `/restaurar` genera una nueva propuesta cuando la regla está instalada.

## Relación con el enunciado

| Requisito | Evidencia que se puede mostrar |
| --- | --- |
| OpenClaw, Node.js y Ollama | OpenClaw corre en Ubuntu, con el modelo Qwen servido desde Windows a través de SSH. |
| Auditoría de la VM | Sockets en escucha, conexión TCP local con Nmap, estado de UFW y la regla de prueba, y resumen de autenticación. |
| Auditoría de la subred | Consulta pasiva de la tabla de vecinos de `192.168.56.0/24`. La cantidad cambia según las entradas aprendidas por la VM. |
| Detección de componentes afectados | Comparación de cuatro paquetes con tres avisos seleccionados para Ubuntu 20.04. Se muestra la revisión instalada, la que corrige el aviso y los identificadores CVE. |
| Aprobación explícita | **Aprobar** y **Rechazar** en el chat web. El cambio reversible se aplica al servicio HTTP de demostración. |
| Comprobación de la acción | La bitácora muestra la regla y la sonda HTTP antes y después. El diario del servicio registra la decisión y el resultado. |

Los resultados de versiones describen el estado del paquete frente al aviso. La demostración comprueba disponibilidad y filtrado para un servicio HTTP local. [OpenSSH](https://ubuntu.com/security/notices/USN-7457-1), [OpenSSL](https://ubuntu.com/security/notices/USN-7278-1), [sudo](https://ubuntu.com/security/notices/USN-4705-1).

## Demostración en vivo

1. Ejecuta `/audit_network`. Abre las secciones de Nmap, subred y avisos. Muestra junto a un hallazgo la versión instalada y el número del aviso.
2. Pulsa **Rechazar** en la primera propuesta. La bitácora registra el rechazo y una nueva auditoría sigue mostrando el servicio de prueba accesible.
3. Pulsa **Aprobar** tras la segunda auditoría. En la tarjeta del resultado, muestra **Antes** con la regla ausente y HTTP respondiendo, y **Después** con la regla instalada y HTTP sin respuesta.
4. Escribe `/restaurar` y pulsa **Aprobar** en su propuesta. La última tarjeta muestra que se retiró la regla y el servicio volvió a responder.

En una ejecución comprobada, Nmap revisó siete puertos TCP, la tabla local incluyó dos vecinos y OpenClaw destacó cuatro paquetes con correcciones pendientes. Los JSON de validación conservan resultados de las pruebas del canal web y de la prueba local del firewall. [Validación web](../validacion-web.json), [validación del entorno](../validacion-runtime.json).

## Leer el código

| Archivo | Qué revisar |
| --- | --- |
| [`network_audit.py`](../secops/network_audit.py) | Alcance de Nmap, lectura de vecinos y comparación de paquetes con `dpkg`. |
| [`chat.py`](../secops/chat.py) | Evidencia local, selección de hallazgos y llamada a OpenClaw. |
| [`web_chat.py`](../secops/web_chat.py) | Comandos, sesión, aprobación, restauración y evidencia antes y después. |
| [`firewall.py`](../secops/firewall.py) | Regla fija y comprobación de su estado. |
| [`TOOLS.md`](../openclaw/TOOLS.md) | Herramientas y permisos de la implementación. |
| [`tests/`](../tests/) | Pruebas de auditoría y controles de aprobación. |
