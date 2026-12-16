'use strict';

const get = id => document.getElementById(id);
const ui = {
    audit: get('messages'), viewport: get('viewport'), welcome: get('welcome'),
    proposal: get('proposal'), title: get('proposal-title'), detail: get('proposal-detail'),
    expiry: get('expiry'), processing: get('processing'), connection: get('connection'),
    form: get('chat-form'), input: get('command'), feedback: get('feedback')
};
const controls = [...document.querySelectorAll('[data-command], #send, #approve, #reject')];
let state;
let connected = false;
let sending = false;
let refreshing = false;
let lastRevision;
let poll;

function node(tag, text, className) {
    const element = document.createElement(tag);
    if (text !== undefined) element.textContent = text;
    if (className) element.className = className;
    return element;
}

function evidenceList(label, rows, description) {
    const details = node('details');
    details.append(node('summary', label));
    const list = node('ul');
    list.append(...rows);
    if (rows.length) details.append(list);
    if (description) details.append(node('p', description));
    return details;
}

function auditEvidence(record, evidence) {
    const metrics = node('dl', undefined, 'audit-grid');
    const auth = evidence.auth.disponible ? String(evidence.auth.fallos_ssh_registrados) : 'No disponible';
    const fields = [
        ['Sockets TCP', String(evidence.total_sockets)],
        ['Servicio de prueba', evidence.demo_responde ? 'Responde' : 'Sin respuesta'],
        ['Fallos SSH registrados', auth]
    ];
    for (const [name, value] of fields) {
        const item = node('div');
        item.append(node('dt', name), node('dd', value));
        metrics.append(item);
    }
    const details = node('details');
    details.append(node('summary', 'Ver puertos y firewall'));
    const list = node('ul');
    for (const address of evidence.tcp_en_escucha) {
        const item = node('li');
        item.append(node('code', address));
        list.append(item);
    }
    details.append(list, node('p', `UFW informa ${evidence.firewall.ufw}.`));
    if (evidence.auth.disponible) {
        details.append(node('p', `Se revisaron las últimas ${evidence.auth.lineas_revisadas} líneas de autenticación.`));
    }
    record.append(metrics, details);

    const {nmap, subred, avisos_ubuntu: ubuntu} = evidence;
    if (nmap) {
        const states = {open: 'Abierto', closed: 'Cerrado', filtered: 'Filtrado', sin_resultado: 'Sin resultado'};
        const status = {sin_nmap: 'Nmap no está instalado.', sin_puertos: 'No se observaron puertos TCP candidatos.',
            incompleto: 'Nmap no completó todas las comprobaciones.'};
        const rows = nmap.puertos.map(item => node('li', `TCP ${item.puerto} · ${states[item.estado] || item.estado}`));
        const opened = nmap.puertos.filter(item => item.estado === 'open').length;
        const label = nmap.estado === 'completo' ? `${opened} abiertos de ${rows.length}` : 'ver estado';
        record.append(evidenceList(`Nmap en ${nmap.objetivo} · ${label}`, rows, status[nmap.estado]));
    }
    if (subred) {
        const summary = subred.estado === 'sin_interfaz' ? 'La VM carece de una interfaz en esta subred.' :
            subred.estado === 'incompleto' ? 'Lectura incompleta de la tabla local de vecinos.' :
                'Se consultó la tabla local de vecinos. Solo muestra equipos aprendidos por la VM.';
        const rows = subred.interfaces.map(item => node('li', `VM · ${item.direcciones.join(', ')} · ${item.nombre}`));
        rows.push(...subred.vecinos.map(item => node('li', `${item.ip} · ${item.interfaz} · ${item.estado}`)));
        record.append(evidenceList(`Subred ${subred.red} · ${subred.vecinos.length} vecinos observados`, rows, summary));
    }
    if (ubuntu) {
        const affected = ubuntu.paquetes.filter(item => item.estado === 'pendiente').length;
        const status = {pendiente: 'Corrección pendiente', corregido: 'Corrección de este aviso instalada',
            sin_comparar: 'Versión sin comparar', sin_paquete: 'Paquete ausente'};
        const rows = ubuntu.paquetes.map(item => {
            const row = node('li', `${item.nombre} · ${status[item.estado]}. `);
            if (item.instalada) row.append(`Instalada ${item.instalada}. Corregida desde ${item.corregida}. `);
            const link = node('a', item.aviso);
            link.href = `https://ubuntu.com/security/notices/${encodeURIComponent(item.aviso)}`;
            link.target = '_blank';
            link.rel = 'noopener noreferrer';
            row.append(link, ` · ${item.cve.join(', ')}`);
            return row;
        });
        const summary = ubuntu.estado === 'sin_catalogo' ? 'El catálogo local cubre Ubuntu 20.04.' :
            ubuntu.estado === 'incompleto' ? 'No se completó la comparación de paquetes.' :
                'Comparación de versiones con los avisos seleccionados de Canonical para Ubuntu 20.04.';
        const label = ubuntu.estado === 'completo' ? `${affected} paquetes con correcciones pendientes` : 'ver estado';
        record.append(evidenceList(`Avisos de Ubuntu · ${label}`, rows, summary));
    }
}

function changeEvidence(record, change) {
    const metrics = node('dl', undefined, 'audit-grid');
    for (const [label, value] of [['Antes', change.antes], ['Después', change.despues]]) {
        const state = node('div');
        const rule = value.regla ? 'Regla instalada' : 'Regla ausente';
        const probe = value.responde ? 'HTTP responde' : 'HTTP sin respuesta';
        state.append(node('dt', label), node('dd', `${rule} · ${probe}`));
        metrics.append(state);
    }
    const target = node('p');
    target.append('Sonda HTTP en ', node('code', change.objetivo));
    record.append(metrics, target);
}

function message(item) {
    const record = node('article', undefined, `message ${item.kind}`);
    if (item.title) record.append(node('h2', item.title));
    record.append(node('p', item.text));
    if (item.evidence) auditEvidence(record, item.evidence);
    if (item.change) changeEvidence(record, item.change);
    if (item.at && item.kind !== 'user') {
        const time = node('time', new Date(item.at).toLocaleTimeString('es-CO'), 'event-time');
        time.dateTime = item.at;
        record.append(time);
    }
    return record;
}

function render() {
    ui.connection.textContent = connected ? 'Sesión local' : 'Reconectando';
    ui.connection.classList.toggle('ready', connected);
    for (const control of controls) control.disabled = sending || !connected || Boolean(state?.busy);
    if (!state) return;

    if (lastRevision !== state.revision) {
        const previousCount = ui.audit.childElementCount;
        if (state.messages.length < previousCount || (previousCount === 30 && state.messages.length === 30)) {
            ui.audit.replaceChildren(...state.messages.map(message));
        } else {
            ui.audit.append(...state.messages.slice(previousCount).map(message));
        }
        ui.welcome.hidden = Boolean(state.messages.length);
        ui.proposal.hidden = !state.proposal;
        if (state.proposal) {
            ui.title.textContent = state.proposal.title;
            ui.detail.textContent = state.proposal.detail;
        }
        ui.processing.hidden = !state.busy;
        ui.processing.textContent = state.busy;
        ui.viewport.scrollTop = ui.viewport.scrollHeight;
        lastRevision = state.revision;
    }
    if (state.proposal) {
        const seconds = state.remaining;
        ui.expiry.textContent = `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
    }
}

function showError(text) {
    ui.feedback.hidden = !text;
    ui.feedback.textContent = text;
}

async function refresh() {
    if (refreshing) return;
    refreshing = true;
    clearTimeout(poll);
    try {
        const result = await fetch('/api/state', {cache: 'no-store'});
        if (!result.ok) throw Error('La sesión local no está disponible.');
        const next = await result.json();
        if (!state || next.csrf !== state.csrf) {
            ui.audit.replaceChildren();
            lastRevision = undefined;
        }
        if (!state || next.csrf !== state.csrf || next.revision >= state.revision) state = next;
        connected = true;
    } catch {
        connected = false;
    } finally {
        refreshing = false;
    }
    render();
    poll = setTimeout(refresh, state?.busy ? 700 : 2000);
}

async function submit(payload) {
    if (!state || !connected || sending || state.busy) return;
    sending = true;
    render();
    showError('');
    try {
        const response = await fetch('/api/chat', {
            method: 'POST',
            headers: {'Content-Type': 'application/json', 'X-SecOps-CSRF': state.csrf},
            body: JSON.stringify(payload)
        });
        const result = await response.json();
        if (!response.ok) throw Error(result.error);
        if (payload.command) ui.input.value = '';
    } catch (error) {
        showError(error.message || 'La operación no se pudo enviar.');
    } finally {
        sending = false;
        await refresh();
        ui.input.focus();
    }
}

ui.form.addEventListener('submit', event => {
    event.preventDefault();
    submit({command: ui.input.value.trim()});
});
for (const shortcut of document.querySelectorAll('[data-command]')) {
    shortcut.addEventListener('click', () => submit({command: shortcut.dataset.command}));
}
get('approve').addEventListener('click', () => state?.proposal && submit({decision: 'aprobar', id: state.proposal.id}));
get('reject').addEventListener('click', () => state?.proposal && submit({decision: 'rechazar', id: state.proposal.id}));
render();
refresh();
