import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from secops import network_audit


class NetworkAuditTests(unittest.TestCase):
    def test_nmap_target_stays_local_and_expands_single_aggregate(self):
        xml = '''<nmaprun><host><ports><extraports state="closed" count="1" />
        <port protocol="tcp" portid="22"><state state="open" /></port>
        </ports></host><runstats><finished exit="success" /></runstats></nmaprun>'''
        with patch.object(network_audit, 'query', return_value=xml) as command:
            result = network_audit.nmap_inventory(['0.0.0.0:22', '[::]:22', '127.0.0.1:2121'])
        args = command.call_args.args
        self.assertEqual(args[-1], '127.0.0.1')
        self.assertEqual(args[args.index('-p') + 1], '22,2121')
        self.assertEqual(result['puertos'], [{'puerto': 22, 'estado': 'open'}, {'puerto': 2121, 'estado': 'closed'}])

    def test_subnet_counts_only_learned_neighbors_on_the_lab_network(self):
        addresses = [{'ifname': 'eth0', 'addr_info': [{'local': '192.168.56.104', 'prefixlen': 24}]},
                     {'ifname': 'eth1', 'addr_info': [{'local': '10.0.2.15', 'prefixlen': 24}]}]
        neighbors = [{'dst': '192.168.56.100', 'lladdr': '00:01:02:03:04:05', 'state': ['STALE']},
                     {'dst': '192.168.56.105', 'state': ['FAILED']},
                     {'dst': '192.168.57.1', 'lladdr': '00:01:02:03:04:06', 'state': ['STALE']}]
        with patch.object(network_audit, 'query', side_effect=list(map(json.dumps, (addresses, neighbors)))) as command:
            result = network_audit.passive_subnet()
        self.assertEqual(command.call_count, 2)
        self.assertEqual(command.call_args.args[-4:], ('neigh', 'show', 'dev', 'eth0'))
        self.assertEqual(result['vecinos'], [{'ip': '192.168.56.100', 'interfaz': 'eth0', 'estado': 'STALE'}])

    def test_advisories_use_distribution_versions_and_mark_missing_packages(self):
        packages = 'openssh-server\tinstall ok installed\t1:8.2p1-4ubuntu0.1\nsudo\tinstall ok installed\t1.8.31-1ubuntu1.5\n'
        with patch.object(network_audit.Path, 'read_text', return_value='ID=ubuntu\nVERSION_CODENAME=focal'), \
                patch.object(network_audit.subprocess, 'run', side_effect=[
                    SimpleNamespace(returncode=1, stdout=packages),
                    SimpleNamespace(returncode=0), SimpleNamespace(returncode=1)]) as command:
            result = network_audit.advisory_inventory()
        status = {row['nombre']: row['estado'] for row in result['paquetes']}
        self.assertEqual(status, {'openssh-server': 'pendiente', 'sudo': 'corregido',
                                  'openssl': 'sin_paquete', 'libssl1.1': 'sin_paquete'})
        self.assertEqual(command.call_args_list[1].args[0][-3:], ['1:8.2p1-4ubuntu0.1', 'lt', '1:8.2p1-4ubuntu0.13'])
