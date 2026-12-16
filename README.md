# SecOps AI · Chat web local

OpenClaw corre en la VM Ubuntu `192.168.56.104` con Node.js y el usuario de servicio `secops-agent`. Qwen3.5 2B corre en Ollama nativo en Windows. El chat web local usa el túnel SSH y abre en [127.0.0.1:18790](http://127.0.0.1:18790), sin cuenta de mensajería.

- [Instalación y puesta en marcha](docs/INSTALACION.md)
- [Arquitectura y controles de acceso](docs/ARQUITECTURA.md)

## Probar el chat web

1. Abre [el chat local](http://127.0.0.1:18790) y escribe `/audit_network`. Despliega los resultados de Nmap, los vecinos de la subred y los avisos de Ubuntu. El inventario también incluye UFW, los fallos SSH registrados y el hallazgo que prioriza OpenClaw.
2. Pulsa **Rechazar** para cerrar la primera propuesta. Repite la auditoría y pulsa **Aprobar**. El resultado con hora muestra el estado real de la regla y de la sonda HTTP en `127.0.0.1:2121` antes y después del bloqueo.
3. Escribe `/restaurar` y pulsa **Aprobar** en la nueva solicitud. El chat comprueba que se retiró la regla y que el servicio volvió a responder. El diario del servicio también registra las decisiones y comprobaciones.

La aprobación está ligada a la sesión del navegador, dura hasta cinco minutos y se consume en un uso. El chat sirve en loopback. El modelo interpreta la evidencia y el servicio de firewall solo administra la regla fija de demostración.

Nmap verifica puertos TCP del inventario local contra `127.0.0.1`. Requiere instalar el paquete `nmap` de Ubuntu. En la subred `192.168.56.0/24`, el agente lee la tabla de vecinos de las interfaces de esa red. La lista pasiva depende del tráfico ya observado por la VM. Una fila `STALE` indica una entrada aprendida con anterioridad. El resultado de paquetes compara las revisiones instaladas con tres avisos seleccionados para Ubuntu 20.04 mediante `dpkg`. Las coincidencias describen correcciones pendientes para las versiones de los paquetes. [OpenSSH](https://ubuntu.com/security/notices/USN-7457-1), [OpenSSL](https://ubuntu.com/security/notices/USN-7278-1), [sudo](https://ubuntu.com/security/notices/USN-4705-1).

Si cerraste los túneles, abre una ventana de PowerShell y ejecuta este comando. Mantén Ollama abierto en Windows y deja esta sesión SSH activa mientras usas el chat.

```powershell
ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=20 -L '127.0.0.1:18790:127.0.0.1:18790' -R '127.0.0.1:11434:127.0.0.1:11434' mininet@192.168.56.104
```

Con Ollama ya enlazado a la VM, puedes abrir solo el túnel del chat omitiendo `-R`. En Ubuntu, `systemctl is-active secops-web` y `sudo journalctl -u secops-web -n 25` permiten comprobar el servicio.

## Canal opcional de Telegram

1. En [BotFather](https://t.me/BotFather), envía `/newbot` y elige el nombre del bot. Su nombre de usuario debe terminar en `bot`. Guarda el token en el archivo privado `telegram.env` de SecOps AI en Windows. [Tutorial oficial](https://core.telegram.org/bots/tutorial)
2. Abre el chat privado de tu bot y pulsa **Iniciar**. Completa el emparejamiento con el código indicado para ese despliegue. La VM registra el ID de la cuenta autorizada y usa el token desde `/etc/secops/telegram.env`.
3. Envía `/audit_network`. Espera el inventario y el hallazgo seleccionado por OpenClaw. Aparecerán los botones **Aprobar** y **Rechazar** si el servicio de prueba está accesible. Comprueba primero que el rechazo conserva el estado y luego repite la auditoría para aprobar el bloqueo.
4. Envía `/restaurar` y pulsa **Aprobar**. El bot debe confirmar que retiró la regla y que la sonda responde de nuevo.

Para hacer el emparejamiento directamente desde Ubuntu, ejecuta este comando una sola vez. Te pedirá el token en un campo oculto y mostrará el código que debes enviar al bot.

```bash
cd /opt/secops
sudo /usr/bin/python3 -B -m secops.pair_telegram
```

El puente de Telegram y OpenClaw corren en la misma VM. El puente verifica la cuenta autorizada, la vigencia de la propuesta y el mensaje al que pertenece cada botón. OpenClaw analiza los hallazgos comprobados por la auditoría. El socket local de firewall solo admite la consulta, la instalación y el retiro de la regla fija del servicio de prueba.

Si después de reiniciar debes volver a crear los túneles desde Windows, este comando abre ambos desde la misma sesión SSH. Ollama debe estar activo en Windows antes de probar la auditoría.

```powershell
ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=20 -R '127.0.0.1:11434:127.0.0.1:11434' -R '127.0.0.1:18443:api.telegram.org:443' mininet@192.168.56.104
```

En la VM, `systemctl is-active secops-telegram` comprueba el servicio y `sudo journalctl -u secops-telegram -n 25` muestra su estado. El puente usa la API de Telegram por HTTPS a través del túnel, con validación del certificado de `api.telegram.org`. [Telegram Bot API](https://core.telegram.org/bots/api)

## Prueba alternativa desde la terminal

En Windows, con Ollama activo en `127.0.0.1:11434`, abre el túnel si aún no está en ejecución. Déjalo abierto mientras pruebas el agente.

```powershell
ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=20 -R '127.0.0.1:11434:127.0.0.1:11434' mininet@192.168.56.104
```

En otra ventana, entra a Ubuntu y abre el chat.

```powershell
ssh mininet@192.168.56.104
```

```bash
systemctl is-active secops-openclaw secops-demo
secops-chat
```

1. Escribe `/audit_network`. La auditoría consulta sockets TCP, UFW, la regla de demostración y el conteo de fallos SSH en el registro disponible. OpenClaw destaca un hallazgo comprobado. Si el servicio de demostración responde, el simulador propone protegerlo.
2. Escribe `/aprobar` seguido del código que apareció. Comprueba que la respuesta confirme la regla y el bloqueo de la sonda. Para demostrar el rechazo, usa `/rechazar` seguido del código.
3. Escribe `/restaurar`. El simulador comprueba que la regla se retiró y que el servicio vuelve a responder. Usa `/salir` para cerrar el chat.

El servicio HTTP de demostración escucha en `127.0.0.1:2121`. El inventario se limita a la VM propia. La única escritura es una regla de iptables para ese puerto en loopback. Las consultas se ejecutan con herramientas fijas y el proceso que corre el modelo carece de acceso al firewall. El usuario de SSH confirma los cambios en el simulador.

## Archivos de instalación

- `deploy/install.sh` instala los servicios, el lanzador y la configuración local. El despliegue usa Node.js v24.24.0 en `/opt/secops/runtime/node` y OpenClaw 2026.12.11 en `/opt/secops/runtime/openclaw`.
- [`openclaw/TOOLS.md`](openclaw/TOOLS.md) describe el inventario, la política de aprobación y el alcance de escritura.
- `sudo journalctl -u secops-openclaw -n 30` muestra el estado del agente. `sudo /usr/local/sbin/secops-firewall estado` comprueba el estado de la regla de prueba.
