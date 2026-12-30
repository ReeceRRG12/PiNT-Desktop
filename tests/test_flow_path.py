"""Offline Flow route, adapter and Port ID evidence checks."""
from dataclasses import replace
import socket
import sys
from types import SimpleNamespace as Row
import unittest
from unittest.mock import call, patch

import psutil

from network import flow_path as path


class DestinationTests(unittest.TestCase):
    def test_target_syntax_is_offline(self):
        with patch.object(socket, 'getaddrinfo') as lookup, patch.object(socket, 'socket') as create:
            for value in ('endpoint', 'host-1.example.', '192.0.2.1', '2001:db8::1', 'fe80::1%en0'):
                self.assertEqual(path.validate_target(value), value)
            for invalid in ('', None, 'http://h', 'a:b', 'host:5201', '192.0.2.1:5201',
                            '127.1', '010.0.0.1', '0x7f000001', '999.0.1.2', 'host;who',
                            '--debug', 'a..b', 'bad name', '::', '0.0.0.0', '255.255.255.255',
                            '[::1]:5201', '224.0.0.5', 'ff02::1', 'fe80::1', 'fe80::1%0',
                            'fe80::1%en0%1', '192.0.2.1%2', '::ffff:0.0.0.0'):
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    path.validate_target(invalid)
            for port in (-1, 0, 65536, 5.5, True):
                with self.assertRaises(ValueError):
                    path.resolve('example.test', port)
        lookup.assert_not_called()
        create.assert_not_called()

    def test_candidates_preserve_family_and_scope(self):
        answers = [(socket.AF_INET, 1, 0, '', ('192.0.2.10', 5201))] * 2
        answers.extend((socket.AF_INET6, 1, 0, '', ('fe80::1', 5201, 0, i)) for i in (7, 8, 0))
        with patch.object(socket, 'getaddrinfo', return_value=answers) as lookup:
            self.assertEqual(path.resolve('rack.example', 5201),
                             ['192.0.2.10', 'fe80::1%7', 'fe80::1%8'])
            with patch.object(socket, 'if_nametoindex', return_value=7):
                self.assertEqual(path.resolve('fe80::1%en7', 5201), ['fe80::1%7'])
                self.assertTrue(path.same_address('fe80::01%7', 'fe80::1%en7'))
                self.assertFalse(path.same_address('fe80::1%8', 'fe80::1%en7'))
            lookup.assert_called_once()

    def test_route_queries_udp_source_only(self):
        with patch.object(socket, 'socket') as create:
            sock = create.return_value.__enter__.return_value
            sock.getsockname.return_value = ('fe80::2', 51888, 0, 0)
            self.assertEqual(path.route('fe80::1%7', 5201), 'fe80::2%7')
            create.assert_called_once_with(socket.AF_INET6, socket.SOCK_DGRAM)
            sock.connect.assert_called_once_with(('fe80::1', 5201, 0, 7))
            sock.setsockopt.assert_not_called()
            sock.send.assert_not_called()
            sock.sendto.assert_not_called()
            sock.connect.side_effect = OSError('No route')
            self.assertEqual(path.route('198.51.100.3', 5201), '')
            self.assertEqual(path.route('never-resolve.example', 5201), '')
            self.assertEqual(create.call_count, 2)

    def test_mac_route_scopes_only_the_prediction_socket_before_connect(self):
        with patch.object(sys, 'platform', 'darwin'), patch.object(
                socket, 'if_nametoindex', return_value=7) as index:
            for host, peer, local, expected, level, opt in (
                ('192.0.2.1', ('192.0.2.1', 5201), ('192.0.2.2', 5000),
                 '192.0.2.2', socket.IPPROTO_IP, 25),
                ('fe80::1%7', ('fe80::1', 5201, 0, 7), ('fe80::2', 5000, 0, 0),
                 'fe80::2%7', socket.IPPROTO_IPV6, 125),
            ):
                with self.subTest(host=host), patch.object(socket, 'socket') as create:
                    sock = create.return_value.__enter__.return_value
                    sock.getsockname.return_value = local
                    self.assertEqual(path.route(host, 5201, device='en0'), expected)
                    index.assert_called_with('en0')
                    self.assertEqual(sock.method_calls, [
                        call.setsockopt(level, opt, 7), call.connect(peer), call.getsockname()])

    def test_invalid_device_or_conflicting_zone_never_falls_back(self):
        with patch.object(sys, 'platform', 'darwin'), patch.object(
                socket, 'if_nametoindex', return_value=7) as index, patch.object(
                    socket, 'socket') as create:
            sock = create.return_value.__enter__.return_value
            self.assertEqual(path.route('fe80::1%8', 5201, device='en0'), '')
            sock.setsockopt.assert_not_called()
            sock.setsockopt.side_effect = OSError('Unsupported option')
            self.assertEqual(path.route('192.0.2.1', 5201, device='en0'), '')
            index.side_effect = OSError('Missing interface')
            self.assertEqual(path.route('192.0.2.1', 5201, device='en0'), '')
            sock.connect.assert_not_called()


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.adapters = {
            'en0': [Row(family=socket.AF_INET, address='192.0.2.2')],
            'en7': [Row(family=psutil.AF_LINK, address='00-11-22-33-44-55'),
                    Row(family=socket.AF_INET, address='198.51.100.1'),
                    Row(family=socket.AF_INET6, address='2001:db8::2'),
                    Row(family=socket.AF_INET6, address='fe80::2%en7')],
        }
        self.stats = {'en7': Row(isup=True, speed=1000, duplex=psutil.NIC_DUPLEX_FULL)}
        self.enterContext(patch.object(psutil, 'net_if_addrs', return_value=self.adapters))
        self.enterContext(patch.object(psutil, 'net_if_stats', return_value=self.stats))
        self.io = self.enterContext(patch.object(psutil, 'net_io_counters',
                                    return_value={'en7': Row(errin=1, bytes_sent=15)}))
        self.enterContext(patch.object(socket, 'if_nametoindex', return_value=7))
        self.enterContext(patch.object(sys, 'platform', 'darwin'))
        self.link = self.enterContext(patch('network.platform_info.mac_link_active', return_value=True))

    def test_link_is_recorded_only_as_far_as_it_is_known(self):
        self.link.return_value = False  # No cable, although psutil says that the port is up.
        result = path.snapshot('en7')
        self.assertEqual((result.up, result.speed_mbps, result.duplex, result.addresses), (False, None, None, ()))
        with patch.object(sys, 'platform', 'win32'):
            result = path.snapshot('en7')
            self.assertEqual((result.up, result.speed_mbps, result.duplex), (True, 1000, None))

    def test_native_device_and_unavailable_metadata(self):
        result = path.snapshot('en7')
        self.assertEqual(result.addresses, ('198.51.100.1', '2001:db8::2', 'fe80::2%7'))
        self.assertTrue(path.address_matches('2001:db8:0::2', result))
        self.assertFalse(path.address_matches('192.0.2.2', result))
        self.assertEqual((result.speed_mbps, result.duplex), (1000, 'Full'))
        self.io.assert_called_once_with(pernic=True, nowrap=False)
        self.io.side_effect = OSError()
        self.assertEqual(path.snapshot('en7').counters, {})
        self.assertIsNone(path.snapshot('en0').up)
        self.assertFalse(path.snapshot(None).addresses)
        self.stats['en7'].isup = False
        self.assertFalse(path.snapshot('en7').addresses)
        self.assertEqual([row['name'] for row in path.fallback_interfaces()], ['en0'])
        with patch.object(psutil, 'net_if_stats', side_effect=psutil.AccessDenied()):
            self.assertEqual(path.snapshot('en7').addresses, result.addresses)
            self.assertIn('en7', [row['name'] for row in path.fallback_interfaces()])

    def test_duplicate_address_and_capture_mapping(self):
        iface = Row(name='unmatched', mac='00:11:22:33:44:55', ip='198.51.100.1')
        cached = Row(conf=Row(ifaces={'cap': iface, 'en1': iface}))
        with patch.dict(sys.modules, {'network.capture_backend': Row(scapy=cached)}):
            self.assertEqual(path.snapshot('cap').name, 'en7')
            with patch.object(sys, 'platform', 'darwin'):
                self.assertFalse(path.snapshot('en1').name)
            iface.mac = ''
            self.assertEqual(path.snapshot('cap').name, 'en7')
            self.adapters['vpn'] = [self.adapters['en7'][1]]
            self.assertEqual(path.snapshot('cap').name, '')
            self.assertNotIn(iface.ip, path.snapshot('en7').addresses)

    def test_windows_guid_does_not_guess_from_description_or_fallback_ip(self):
        guid = '11111111-1111-1111-1111-111111111111'
        key = r'\Device\NPF_{' + guid + '}'
        with patch.object(sys, 'platform', 'win32'), patch.object(
                path, '_windows_alias', side_effect=['en7', 'removed']) as alias:
            self.assertEqual(path.snapshot(key).name, 'en7')
            alias.assert_called_once_with(guid)
            self.assertEqual(path.snapshot(key).name, '')

    def test_counter_reset_and_unknown(self):
        before = path.snapshot('en7')
        after = replace(before, counters={'errin': 2, 'bytes_sent': 75})
        link = path.context(before, after)
        self.assertEqual((link['bytes_sent'], link['errin']), (60, 1))
        self.assertIsNone(link['dropout'])
        self.assertFalse(link['link_changed'])
        replaced = path.context(before, replace(after, mac='001122334466'))
        self.assertTrue(replaced['link_changed'])
        self.assertIsNone(replaced['bytes_sent'])
        self.assertIsNone(replaced['errin'])
        self.assertIsNone(replaced['counter_reset'])
        after = replace(before, counters={'errin': 0, 'bytes_sent': 17})
        link = path.context(before, after)
        self.assertTrue(link['counter_reset'])
        self.assertFalse(link['link_changed'])  # macOS byte counters can wrap on an intact link
        self.assertIsNone(link['bytes_sent'])
        self.assertIsNone(path.context(before, replace(before, counters={}))['counter_reset'])


class AttachmentTests(unittest.TestCase):
    def setUp(self):
        self.attachment = path.Attachment()
        self.snap = path.Snapshot('en7', ('192.0.2.2',), True, 1000, 'Full', '001122334455')
        self.device = dict(name='rack.example', port='Gi1/2', vlan=42, protocol='LLDP')

    def test_current_only_then_permanently_invalidated(self):
        for changes in (dict(up=False), dict(up=None), dict(name='en0'), dict(speed_mbps=100),
                        dict(mac='001122334456'), dict(addresses=('192.0.2.3',))):
            with self.subTest(changes=changes):
                self.attachment.record(self.snap, self.device)
                self.assertTrue(self.attachment.active)
                data = self.attachment.check(self.snap)
                self.assertEqual(data['switch_port'], 'Gi1/2')
                self.assertEqual(data['port_observed_utc'], self.snap.utc)
                self.assertEqual(data['port_adapter'], 'en7')
                self.assertEqual(self.attachment.check(replace(self.snap, **changes)), {})
                self.assertEqual(self.attachment.check(self.snap), {})
                self.assertFalse(self.attachment.active)
        self.attachment.record(replace(self.snap, mac=''), self.device)
        self.assertFalse(self.attachment.active)
        self.attachment.record(replace(self.snap, utc='2020-01-01T00:00:00Z'), self.device)
        self.assertFalse(self.attachment.active)

    def test_gap_sleep_and_age_expire(self):
        with patch.object(path.time, 'monotonic') as mono, patch.object(path.time, 'time') as wall:
            mono.return_value = wall.return_value = 0
            self.attachment.record(self.snap, self.device)
            wall.return_value = 30
            self.assertFalse(self.attachment.check(self.snap))
            self.attachment.record(self.snap, self.device)
            mono.return_value = 6
            self.assertFalse(self.attachment.check(self.snap))
            self.attachment.record(self.snap, self.device)
            for i in range(1, 92):
                mono.return_value = 6 + i
                wall.return_value = 30 + i
                self.assertEqual(bool(self.attachment.check(self.snap)), i <= 90)
