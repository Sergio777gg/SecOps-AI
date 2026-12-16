"""Read-only evidence from the local VM and its kernel neighbor cache."""
import ipaddress
import json
from pathlib import Path
import subprocess
from xml.etree import ElementTree


LOOPBACK = '127.0.0.1'
LAB_NETWORK = ipaddress.IPv4Network('192.168.56.0/24')
IP = '/usr/sbin/ip'
CATALOG = (
    (('openssh-server',), 'USN-7457-1', '1:8.2p1-4ubuntu0.13', ('CVE-2025-32728',)),
    (('openssl', 'libssl1.1'), 'USN-7278-1', '1.1.1f-1ubuntu2.24', ('CVE-2024-9143', 'CVE-2024-13176')),
    (('sudo',), 'USN-4705-1', '1.8.31-1ubuntu1.2', ('CVE-2021-3156', 'CVE-2021-23239')),
)


def query(*args, timeout=5):
    return subprocess.check_output(args, stderr=subprocess.DEVNULL, text=True, timeout=timeout)


def nmap_inventory(sockets):
    candidates = (address.rsplit(':', 1)[-1] for address in sockets)
    ports = sorted({int(port) for port in candidates
                    if port.isascii() and port.isdecimal() and 0 < int(port) <= 65535})
    evidence = {'objetivo': LOOPBACK, 'puertos': []}
    if not ports:
        return dict(evidence, estado='sin_puertos')
    try:
        output = query('/usr/bin/nmap', '-n', '-Pn', '-sT', '--max-retries', '1', '--host-timeout', '8s',
                       '--max-rate', '30', '-p', ','.join(map(str, ports)), '-oX', '-', LOOPBACK, timeout=12)
        scan = ElementTree.fromstring(output)
        completed = scan.find('./runstats/finished')
        if completed is None or completed.get('exit') != 'success':
            return dict(evidence, estado='incompleto')
        states = {}
        for item in scan.findall('./host/ports/port'):
            state = item.find('state')
            if item.get('protocol') == 'tcp' and state is not None:
                states[int(item.attrib['portid'])] = state.attrib['state']
        # Nmap may aggregate all unlisted ports under a single state in XML.
        groups = scan.findall('./host/ports/extraports')
        missing = set(ports) - states.keys()
        if len(groups) == 1 and int(groups[0].attrib['count']) == len(missing):
            states.update(dict.fromkeys(missing, groups[0].attrib['state']))
    except FileNotFoundError:
        return dict(evidence, estado='sin_nmap')
    except (OSError, subprocess.SubprocessError, ElementTree.ParseError, KeyError, ValueError):
        return dict(evidence, estado='incompleto')
    evidence['puertos'] = [{'puerto': port, 'estado': states.get(port, 'sin_resultado')} for port in ports]
    return dict(evidence, estado='incompleto' if set(ports) - states.keys() else 'completo')


def passive_subnet():
    evidence = {'red': str(LAB_NETWORK), 'interfaces': [], 'vecinos': []}
    try:
        interfaces = json.loads(query(IP, '-j', '-4', 'addr', 'show', 'up'))
        for interface in interfaces:
            name = interface['ifname']
            addresses = []
            for item in interface['addr_info']:
                local = ipaddress.IPv4Interface('{}/{}'.format(item['local'], item['prefixlen']))
                if local.network == LAB_NETWORK:
                    addresses.append(str(local.ip))
            if not addresses:
                continue
            evidence['interfaces'].append({'nombre': name, 'direcciones': addresses})
            for neighbor in json.loads(query(IP, '-j', '-4', 'neigh', 'show', 'dev', name)):
                address = ipaddress.IPv4Address(neighbor['dst'])
                if address in LAB_NETWORK and str(address) not in addresses and neighbor.get('lladdr'):
                    evidence['vecinos'].append({'ip': str(address), 'interfaz': name,
                                               'estado': ', '.join(neighbor.get('state', [])) or 'DESCONOCIDO'})
    except (OSError, subprocess.SubprocessError, KeyError, ValueError):
        return dict(evidence, estado='incompleto')
    evidence['vecinos'].sort(key=lambda item: (ipaddress.IPv4Address(item['ip']), item['interfaz']))
    return dict(evidence, estado='completo' if evidence['interfaces'] else 'sin_interfaz')


def advisory_inventory():
    evidence = {'distribucion': 'Ubuntu 20.04 LTS', 'paquetes': []}
    try:
        release = dict(line.split('=', 1) for line in Path('/etc/os-release').read_text().splitlines() if '=' in line)
        if release.get('ID', '').strip('"') != 'ubuntu' or release.get('VERSION_CODENAME', '').strip('"') != 'focal':
            return dict(evidence, estado='sin_catalogo')
        names = [package for packages, *_ in CATALOG for package in packages]
        result = subprocess.run(['/usr/bin/dpkg-query', '-W', '-f=${Package}\t${Status}\t${Version}\n', *names],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, text=True)
        if result.returncode not in (0, 1):
            return dict(evidence, estado='incompleto')
        installed = {name: version for name, status, version in (line.split('\t') for line in result.stdout.splitlines())
                     if status.split()[-1:] == ['installed'] and version}
        for packages, notice, fixed, cves in CATALOG:
            for package in packages:
                version = installed.get(package)
                status = 'sin_paquete'
                if version:
                    comparison = subprocess.run(['/usr/bin/dpkg', '--compare-versions', version, 'lt', fixed],
                                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
                    status = {0: 'pendiente', 1: 'corregido'}.get(comparison.returncode, 'sin_comparar')
                evidence['paquetes'].append({'nombre': package, 'instalada': version, 'corregida': fixed,
                                             'aviso': notice, 'cve': cves, 'estado': status})
    except (OSError, subprocess.SubprocessError, ValueError):
        return dict(evidence, estado='incompleto')
    return dict(evidence, estado='completo')
