# Instalación de SecOps AI

La configuración comprobada usa Windows para Ollama y una VM Ubuntu 20.04 LTS de 64 bits para el chat, OpenClaw y el servicio de prueba. El navegador de Windows accede al chat mediante SSH. La versión de la VM y su red `192.168.56.0/24` son las que cubren los lectores de avisos de Ubuntu y vecinos del laboratorio.

| Componente | Requisito |
| --- | --- |
| Windows | Ollama, cliente OpenSSH y un navegador. |
| VM | Ubuntu 20.04 LTS x86_64 con systemd, cuenta `mininet` con `sudo` y servidor SSH. |
| Descargas | Acceso a los repositorios de Ubuntu, Node.js y npm desde la VM durante la instalación. Ollama descarga el modelo en Windows. |

## Si la VM ya tiene SecOps AI

Inicia los servicios en Ubuntu y continúa con el túnel de Windows. El despliegue instalado conserva sus credenciales internas en `/etc/secops/`.

```bash
sudo systemctl start secops-demo.service secops-openclaw.service secops-web.service
systemctl is-active secops-demo secops-openclaw secops-web secops-firewall.socket
```

## Instalar en una VM nueva

1. Usa una VM Ubuntu con una interfaz de laboratorio `192.168.56.0/24` accesible desde Windows. `ip -4 -br addr` muestra su dirección. La guía usa `192.168.56.104` como ejemplo. En una instalación mínima de Ubuntu, la cuenta se puede crear con `sudo adduser mininet` y agregar al grupo administrativo con `sudo usermod -aG sudo mininet`.
2. En Ubuntu, instala los paquetes base desde los repositorios oficiales de Ubuntu. El paquete `nmap` se distribuye en la sección Universe de Ubuntu 20.04.

   ```bash
   sudo apt update
   sudo apt install ca-certificates curl unzip xz-utils openssl git python3 iproute2 iptables ufw nmap openssh-server
   sudo systemctl enable --now ssh
   ```

3. Copia el ZIP a Ubuntu. Desde la carpeta que contiene el ZIP en Windows, usa la dirección de tu VM.

   ```powershell
   scp .\SecOps-AI.zip 'mininet@192.168.56.104:~/'
   ```

4. En Ubuntu, abre la sesión como `mininet`, extrae el código y ejecuta los instaladores.

   ```bash
   unzip ~/SecOps-AI.zip -d ~/secops-entrega
   cd ~/secops-entrega/SecOps-AI
   python3 -B -m unittest discover -s tests -v
   sh deploy/install-runtime.sh
   sudo sh deploy/install.sh
   sudo sh deploy/install-web.sh
   systemctl is-active secops-demo secops-openclaw secops-web secops-firewall.socket
   ```

`install-runtime.sh` descarga Node.js `24.24.0` y OpenClaw `2026.12.11`, verifica las sumas de los paquetes y comprueba ambos ejecutables antes de instalarlos en `/opt/secops/runtime`. `install.sh` genera el token local y configura el agente y el servicio de prueba. `install-web.sh` instala el chat y el socket de administración del firewall. [Node.js](https://nodejs.org/dist/v24.24.0/SHASUMS256.txt), [versión de OpenClaw](https://github.com/openclaw/openclaw/releases/tag/v2026.12.11), [instalación de OpenClaw](https://docs.openclaw.ai/install).

Si la VM solo tiene un adaptador de red solo-anfitrión, habilita acceso temporal a Internet en la VM para la instalación de paquetes. En VirtualBox se puede usar un segundo adaptador en modo NAT conservando la interfaz de laboratorio para SSH.

## Iniciar Ollama y abrir el chat

1. Instala y abre Ollama en Windows. Descarga el modelo desde PowerShell. [Descarga de Ollama](https://ollama.com/download/windows), [modelo Qwen3.5](https://ollama.com/library/qwen3.5:2b-q4_K_M).

   ```powershell
   ollama pull qwen3.5:2b-q4_K_M
   ollama list
   ```

2. En Windows, crea los dos reenvíos de loopback en una sesión SSH. Deja la ventana de PowerShell abierta durante la demostración.

   ```powershell
   ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=20 -L '127.0.0.1:18790:127.0.0.1:18790' -R '127.0.0.1:11434:127.0.0.1:11434' mininet@192.168.56.104
   ```

3. Abre el chat web en Windows y ejecuta `/audit_network`. El [guion de sustentación](ESTUDIO.md#demostración-en-vivo) describe la secuencia de rechazo, bloqueo y restauración. [Chat web local](http://127.0.0.1:18790).

## Comprobar el entorno

Con el túnel abierto, `curl -fsS http://127.0.0.1:11434/api/tags` en Ubuntu debe mostrar `qwen3.5:2b-q4_K_M`. En Windows, `ollama ps` durante una inferencia muestra el modelo cargado. El chat puede seguir mostrando la evidencia local si falla la priorización del modelo. [Proveedor Ollama de OpenClaw](https://docs.openclaw.ai/providers/ollama).

```bash
sudo journalctl -u secops-web -u secops-openclaw -n 40 --no-pager
```

Para detener el entorno tras restaurar la regla de prueba, cierra la sesión del túnel y detén los servicios desde Ubuntu.

```bash
sudo systemctl stop secops-web.service secops-openclaw.service secops-demo.service secops-firewall.socket
```
