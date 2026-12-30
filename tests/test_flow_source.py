"""Native setup with fictional interfaces and no route, DNS or engine calls."""

from dataclasses import FrozenInstanceError, replace
import os
import unittest
from unittest.mock import patch

from network.flow_path import Snapshot
from network.flow_source import prepare, sources

FIRST, SECOND, SERVER = "192.0.2.10", "192.0.2.11", "192.0.2.20"
LINK = Snapshot("en7", (FIRST, SECOND, "2001:db8::1"), True, mac="001122334455")
CANARY = "private diagnostic"
INVALID = ("", "localhost", "rack.example", "127.0.0.1", "127.1", "127.8.9.10",
           "0.0.0.0", "0.1.2.3", "224.0.0.1", "240.0.0.1", "255.255.255.255",
           "192.0.2.010", "192.0.2.10%en7", "2001:db8::1", "::ffff:192.0.2.10", 1, None)


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, PINT_FLOW_OFFLINE="1"))
        self.preview = self.enterContext(patch("flow.network.native_path"))
        for name in ("socket.socket.__init__", "socket.getaddrinfo", "socket.if_nametoindex",
                     "subprocess.Popen", "network.flow_path.snapshot", "network.flow_engine.run",
                     "psutil.net_if_addrs", "psutil.net_if_stats"):
            attempt = self.enterContext(patch(name, side_effect=AssertionError(name)))
            self.addCleanup(attempt.assert_not_called)

    def test_no_preview_when_offline_or_selection_has_changed(self):
        review = prepare(LINK, FIRST, SERVER, "5202")
        with self.assertRaises(ValueError):
            review.check_local(LINK)
        with patch("network.flow_engine.offline", return_value=False):
            with self.assertRaises(ValueError):
                review.check_local(replace(LINK, up=False))
        self.preview.assert_not_called()

    def test_preview_requires_an_exact_local_path(self):
        review = prepare(LINK, SECOND, SERVER, "5310")
        expected = dict(interface=LINK.name, source=SECOND, destination=SERVER,
                        port=5310, family="IPv4")
        with patch("network.flow_engine.offline", return_value=False):
            self.preview.return_value = expected
            self.assertIsNone(review.check_local(LINK))
            self.preview.assert_called_once_with(SERVER, 5310, SECOND)
            for change in (dict(interface="en8"), dict(source=FIRST), dict(destination=FIRST),
                           dict(port=5202), dict(family="IPv6")):
                self.preview.return_value = dict(expected, **change)
                with self.subTest(change=change), self.assertRaises(ValueError):
                    review.check_local(LINK)
            self.preview.return_value = {}
            with self.assertRaises(ValueError):
                review.check_local(LINK)
            self.preview.side_effect = OSError(CANARY)
            with self.assertRaises(ValueError) as caught:
                review.check_local(LINK)
            self.assertNotIn(CANARY, str(caught.exception))
            self.assertIsNone(caught.exception.__context__)

    def test_only_explicit_available_sources(self):
        self.assertEqual(sources(replace(LINK, addresses=(FIRST, *INVALID, SECOND))), (FIRST, SECOND))
        for change in (dict(up=False), dict(up=None), dict(up=1), dict(name=" "),
                       dict(addresses=()), dict(addresses=("2001:db8::1",))):
            link = replace(LINK, **change)
            with self.subTest(change=change):
                self.assertEqual(sources(link), ())
                with self.assertRaises(ValueError):
                    prepare(link, FIRST, SERVER, "5202")
        for source in (*INVALID, "192.0.2.12"):
            with self.subTest(source=source), self.assertRaises(ValueError):
                prepare(LINK, source, SERVER, "5202")

    def test_pinned_plan_and_review_are_immutable(self):
        from flow.model import Plan

        review = prepare(LINK, SECOND, SERVER, "5202")
        self.assertEqual(review.plan, Plan(bind=SECOND, host=SERVER, port=5202,
                                           duration=2, rate=1, direction="sequential"))
        self.assertEqual((review.interface, review.mac), (LINK.name, LINK.mac))
        with self.assertRaises(FrozenInstanceError):
            review.interface = "en8"
        with self.assertRaises(FrozenInstanceError):
            review.plan.bind = FIRST
        for port in ("1", "65535"):
            self.assertEqual(prepare(LINK, SECOND, SERVER, port).plan.port, int(port))

    def test_only_remote_ipv4_and_valid_native_ports(self):
        for destination in (*INVALID, FIRST, SECOND):
            with self.subTest(destination=destination), self.assertRaises(ValueError):
                prepare(LINK, FIRST, destination, "5202")
        for port in ("", "0", "-1", "5201", "05201", "+5202", " 5202", "５２０２",
                     "5202.0", "65536", "9" * 5000, 5202, True, None):
            with self.subTest(port=port), self.assertRaises(ValueError):
                prepare(LINK, FIRST, SERVER, port)

    def test_sequential_profile_allows_only_whole_mbps_within_limits(self):
        for rate in (1, 25, 100):
            plan = prepare(LINK, SECOND, SERVER, "5202", rate=rate).plan
            self.assertEqual((plan.rate, plan.direction, plan.duration, plan.streams),
                             (rate, "sequential", 2, 1))
        for rate in (True, False, 0, -1, 101, 1.0, 1.5, "0", "1", "AUTO", " auto", None):
            with self.subTest(rate=rate), self.assertRaises(ValueError):
                prepare(LINK, SECOND, SERVER, "5202", rate=rate)
        self.preview.assert_not_called()

    def test_speed_test_requires_explicit_auto_and_exact_factory_settings(self):
        from flow import native
        from flow.model import Plan

        limited = prepare(LINK, FIRST, SERVER, "5202")
        self.assertFalse(limited.automatic)
        self.assertEqual((limited.plan.rate, limited.plan.duration), (1, 2))
        with patch.object(native, "speed_plan", wraps=native.speed_plan) as factory:
            review = prepare(LINK, FIRST, SERVER, "5300", rate="auto")
            factory.assert_called_once_with(bind=FIRST, host=SERVER, port=5300)
        self.assertTrue(review.automatic)
        self.assertEqual(review.plan, Plan(bind=FIRST, host=SERVER, port=5300, duration=10,
                                           rate=0, direction="sequential", protocol="TCP", streams=1))
        for factory in (None, lambda **kwargs: limited.plan):
            with patch.object(native, "speed_plan", factory), self.assertRaises(ValueError):
                prepare(LINK, FIRST, SERVER, "5202", rate="auto")
        self.preview.assert_not_called()

    def test_verify_rechecks_identity_source_and_destination(self):
        review = prepare(LINK, FIRST, SERVER, "5202")
        review.verify(replace(LINK, addresses=(SECOND, FIRST), counters={"bytes_sent": 200}))
        for change in (dict(name="en8"), dict(mac="112233445566"), dict(mac=""),
                       dict(up=False), dict(up=None), dict(addresses=(SECOND,)),
                       dict(addresses=(FIRST, SERVER))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                review.verify(replace(LINK, **change))

    def test_incompatible_release_and_rejected_plan_fail_closed(self):
        # flow.model copies VERSION on first import. Load the genuine release first.
        self.assertEqual(prepare(LINK, FIRST, SERVER, "5202").plan.host, SERVER)
        private = CANARY
        with patch("flow.brand.VERSION", "0.5"), self.assertRaises(ValueError):
            prepare(LINK, FIRST, SERVER, "5202")
        with patch("flow.native.validate_plan", side_effect=ValueError(private)) as validate:
            with self.assertRaises(ValueError) as caught:
                prepare(LINK, FIRST, SERVER, "5202")
            validate.assert_called_once()
            self.assertNotIn(private, str(caught.exception))
        for inputs in ((private, SERVER, "5202"), (FIRST, private, "5202"), (FIRST, SERVER, private)):
            with self.assertRaises(ValueError) as caught:
                prepare(LINK, *inputs)
            self.assertNotIn(private, str(caught.exception))


class AdapterMetadataTests(unittest.TestCase):
    """Both production readers see the same fictional adapters, including a shared IP."""

    def test_cross_check_with_released_flow_and_no_capture_fallback(self):
        import socket
        import sys
        from types import SimpleNamespace as Row

        import psutil

        from network import flow_path

        def ipv4(address):
            return Row(family=socket.AF_INET, address=address, netmask="255.255.255.0")

        adapters = {
            "en7": [Row(family=psutil.AF_LINK, address="00:11:22:33:44:55"), ipv4(FIRST),
                    ipv4(SECOND), Row(family=socket.AF_INET6, address="fe80::1%en7")],
            "en8": [ipv4("198.51.100.5"), ipv4(SECOND)],
        }
        stats = {key: Row(isup=True, mtu=1500, speed=1000, duplex=2) for key in adapters}
        self.enterContext(patch.dict(os.environ, PINT_FLOW_OFFLINE="1"))
        addrs = self.enterContext(patch.object(psutil, "net_if_addrs", return_value=adapters))
        self.enterContext(patch.object(psutil, "net_if_stats", return_value=stats))
        self.enterContext(patch("network.platform_info.mac_link_active", return_value=True))
        for name in ("psutil.net_io_counters", "socket.if_nametoindex", "socket.socket.__init__",
                     "socket.getaddrinfo", "subprocess.Popen", "network.flow_path.route"):
            attempt = self.enterContext(patch(name, side_effect=AssertionError(name)))
            self.addCleanup(attempt.assert_not_called)
        self.assertFalse(flow_path.snapshot("en7", native=True).addresses)
        addrs.assert_not_called()
        with patch("network.flow_engine.offline", return_value=False):
            link = flow_path.snapshot("en7", native=True)
            self.assertEqual(sources(link), (FIRST,))
            self.assertEqual(link.mac, "001122334455")
            review = prepare(link, FIRST, SERVER, "5202")
            review.check_local(link)
            for target in ("198.51.100.5", "192.0.2.255", "192.0.2.0", SECOND):
                with self.subTest(target=target), self.assertRaises(ValueError):
                    prepare(link, FIRST, target, "5202").check_local(link)
            cached = Row(conf=Row(ifaces={"old": Row(name="en7", ip=FIRST)}))
            with patch.dict(sys.modules, {"network.capture_backend": Row(scapy=cached)}):
                self.assertFalse(flow_path.snapshot("old", native=True).addresses)
            with patch.object(sys, "platform", "win32"), patch.object(
                    flow_path, "_windows_alias", side_effect=["en7", "gone"]):
                guid = r"\Device\NPF_{11111111-1111-1111-1111-111111111111}"
                self.assertEqual(sources(flow_path.snapshot(guid, native=True)), (FIRST,))
                self.assertFalse(flow_path.snapshot(guid, native=True).addresses)
            stats["en7"].isup = False
            with self.assertRaises(ValueError):
                review.check_local(link)
