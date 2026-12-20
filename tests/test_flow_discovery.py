"""Exercise the real DNS-SD record cache with no sockets, lookups or workers."""

from dataclasses import replace
from ipaddress import ip_address
import os
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

import zeroconf
import zeroconf.asyncio

from network import flow_discovery as discovery, flow_engine
from network.flow_discovery import Server, discover
from network.flow_path import Snapshot

SOURCE, OTHER, HOST = "192.0.2.10", "192.0.2.11", "192.0.2.20"
LINK = Snapshot("en7", (SOURCE, OTHER, "2001:db8::1"), True, mac="001122334455")
SERVICE = "_pint-flow._tcp.local."
SPEED = dict(txtvers="1", version="0.5", mode="speed", wire="2", seconds="10")
LIMITED = dict(txtvers="1", version="0.5", mode="limited", wire="1", seconds="2",
               max_bps="1000000")


def run_inline(coroutine):
    """All awaits are mocked. Avoid creating an event loop's socket pair."""
    try:
        coroutine.send(None)
    except StopIteration as completed:
        return completed.value
    finally:
        coroutine.close()
    raise AssertionError("Unexpected suspension during the in-memory check.")


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, PINT_FLOW_OFFLINE="1"))
        self.offline = self.enterContext(patch.object(flow_engine, "offline", return_value=False))
        for name in ("socket.socket.__init__", "socket.getaddrinfo", "subprocess.Popen",
                     "threading.Thread.start"):
            attempt = self.enterContext(patch(name, side_effect=AssertionError(name)))
            self.addCleanup(attempt.assert_not_called)
        self.enterContext(patch.object(discovery.asyncio, "run", run_inline))
        self.sleep = self.enterContext(patch.object(discovery.asyncio, "sleep"))
        self.mdns = self.enterContext(patch.object(zeroconf.asyncio, "AsyncZeroconf"))
        self.zc = SimpleNamespace(cache=zeroconf.DNSCache(), engine=SimpleNamespace(senders=[1]),
                                  async_wait_for_start=AsyncMock())
        self.mdns.return_value.__aenter__.return_value = SimpleNamespace(zeroconf=self.zc)
        self.browser = self.enterContext(patch.object(zeroconf.asyncio, "AsyncServiceBrowser"))
        self.browser.return_value.__aenter__.side_effect = self.announce
        self.records = []
        self.cancel = Event()
        self.enterContext(patch.object(discovery, "_SECONDS", 0))

    def publish(self, label, host=HOST, port=5202, txt=SPEED):
        addresses = [host] if isinstance(host, str) else host
        service = zeroconf.ServiceInfo(
            SERVICE, label + "." + SERVICE, port=port, server=f"server-{len(self.records)}.local.",
            addresses=[ip_address(addr).packed for addr in addresses], properties=txt,
        )
        self.zc.cache.async_add_records([service.dns_service(), service.dns_text(), *service.dns_addresses()])
        self.records.append(service.name)

    def announce(self):
        listener = self.browser.call_args.kwargs["listener"]
        for name in self.records:
            listener.add_service(self.zc, SERVICE, name)
        return listener

    def test_selected_interface_and_flow_05_records(self):
        self.publish("PiNT Flow 192-0-2-20 (5202)")
        self.publish("Limited", "192.0.2.9", 5300, LIMITED)
        self.publish("Unspecified mode", HOST, 5301, {})
        self.assertEqual(discover(LINK, OTHER, self.cancel), (
            Server("Limited", "192.0.2.9", 5300, "limited", 2, 1_000_000),
            Server("PiNT Flow 192-0-2-20 (5202)", HOST, 5202, "speed", 10),
            Server("Unspecified mode", HOST, 5301),
        ))
        self.mdns.assert_called_once_with(interfaces=[OTHER], ip_version=zeroconf.IPVersion.V4Only)
        self.assertEqual(self.browser.call_args.args, (self.zc, SERVICE))
        self.browser.return_value.__aexit__.assert_awaited_once()
        self.mdns.return_value.__aexit__.assert_awaited_once()

    def test_duplicate_and_withdrawn_records_and_unrelated_updates(self):
        self.publish("Alias", txt={})
        self.publish("Ready")
        self.publish("Stopped", port=5301)
        self.publish("No PTR", port=5302)
        no_ptr = self.records.pop()

        def changes():
            listener = self.announce()
            listener.remove_service(self.zc, SERVICE, self.records[-1].upper())
            listener.add_service(self.zc, "_http._tcp.local.", no_ptr)
            listener.update_service(self.zc, SERVICE, no_ptr)
            listener.add_service(self.zc, SERVICE, "Unresolved." + SERVICE)

        self.browser.return_value.__aenter__.side_effect = changes
        self.assertEqual(discover(LINK, SOURCE, self.cancel), (Server("Ready", HOST, 5202, "speed", 10),))

    def test_conflicting_profiles_do_not_suggest_a_mode(self):
        self.publish("One", txt=LIMITED)
        self.publish("Two", txt=SPEED)
        self.publish("Three", txt={})
        self.assertEqual(discover(LINK, SOURCE, self.cancel), ())

    def test_reject_bad_paths_and_unusable_limits(self):
        for i, host in enumerate((SOURCE, OTHER, "127.0.0.1", "0.0.0.0", "224.0.0.251",
                                  "255.255.255.255", "2001:db8::5", [HOST, "192.0.2.21"])):
            self.publish("Host " + str(i), host)
        self.publish("iPerf3", port=5201)
        self.publish("Invalid port", port=0)
        for i, txt in enumerate((
                dict(SPEED, wire="1"), dict(SPEED, txtvers="2"), dict(SPEED, mode="unknown"),
                dict(SPEED, version="bad"), dict(SPEED, MODE="limited"),
                dict(SPEED, seconds="1"), dict(SPEED, max_bps="1"), dict(mode="speed"),
                dict(LIMITED, wire="2"), dict(LIMITED, seconds="1"), dict(LIMITED, seconds="11"),
                dict(LIMITED, max_bps="999999"), dict(LIMITED, max_bps="100000001"),
                dict(LIMITED, max_bps="123e4567"), dict(LIMITED, max_bps=None))):
            self.publish("Invalid terms " + str(i), txt=txt)
        self.assertEqual(discover(LINK, SOURCE, self.cancel), ())

    def test_bounded_names_only(self):
        listener = discovery._Instances()
        for label in ("", " ", "hidden\nport", "bad\u202ehost", "a" * 64, "£" * 32):
            listener.add_service(self.zc, SERVICE, label + "." + SERVICE)
        self.assertFalse(listener.names)
        for number in range(100):
            listener.add_service(self.zc, SERVICE, f"Server {number}." + SERVICE)
        self.assertEqual(len(listener.names), 64)

    def test_unusable_adapter_offline_and_pre_cancelled_do_no_io(self):
        for link, address in ((LINK, "192.0.2.99"), (replace(LINK, up=False), SOURCE),
                              (LINK, "2001:db8::1")):
            with self.assertRaises(ValueError):
                discover(link, address, self.cancel)
        self.offline.return_value = True
        with self.assertRaisesRegex(ValueError, "offline"):
            discover(LINK, SOURCE, self.cancel)
        self.offline.return_value = False
        self.cancel.set()
        self.assertEqual(discover(LINK, SOURCE, self.cancel), ())
        self.mdns.assert_not_called()

    def test_cancel_during_browse_discards_records_and_closes_both_handles(self):
        self.publish("Found")
        self.sleep.side_effect = lambda delay: self.cancel.set()
        with patch.object(discovery, "_SECONDS", 4):
            self.assertEqual(discover(LINK, SOURCE, self.cancel), ())
        self.sleep.assert_awaited_once_with(0.1)
        self.browser.return_value.__aexit__.assert_awaited_once()
        self.mdns.return_value.__aexit__.assert_awaited_once()

    def test_single_deadline_with_no_per_host_wait(self):
        for i in range(16):
            self.records.append(f"Missing {i}." + SERVICE)
        with (patch.object(discovery, "_SECONDS", 4),
              patch.object(discovery, "monotonic", side_effect=(1, 1, 4.95, 5.01))):
            self.assertEqual(discover(LINK, SOURCE, self.cancel), ())
        self.assertEqual(self.sleep.await_count, 2)
        self.assertAlmostEqual(self.sleep.await_args_list[0].args[0], 0.1)
        self.assertAlmostEqual(self.sleep.await_args_list[1].args[0], 0.05)

    def test_startup_timeout_closes_without_browsing(self):
        self.zc.async_wait_for_start.side_effect = zeroconf.NotRunningException()
        with self.assertRaisesRegex(ValueError, "IPv4"):
            discover(LINK, SOURCE, self.cancel)
        self.zc.async_wait_for_start.assert_awaited_once_with(timeout=1.0)
        self.browser.assert_not_called()
        self.mdns.return_value.__aexit__.assert_awaited_once()

    def test_hold_after_socket_setup_prevents_queries(self):
        def suspend(timeout):
            self.offline.return_value = True
        self.zc.async_wait_for_start.side_effect = suspend
        with self.assertRaisesRegex(ValueError, "offline"):
            discover(LINK, SOURCE, self.cancel)
        self.browser.assert_not_called()
        self.mdns.return_value.__aexit__.assert_awaited_once()

    def test_no_multicast_or_startup_failure_leaves_manual_fallback(self):
        self.zc.engine.senders = []
        with self.assertRaisesRegex(ValueError, "IPv4"):
            discover(LINK, SOURCE, self.cancel)
        self.browser.assert_not_called()
        self.zc.engine.senders = [1]
        self.browser.side_effect = OSError("private diagnostic")
        with self.assertRaisesRegex(ValueError, "IPv4") as error:
            discover(LINK, SOURCE, self.cancel)
        self.assertNotIn("private", str(error.exception))
        self.assertIsNone(error.exception.__context__)
        self.assertEqual(self.mdns.return_value.__aexit__.await_count, 2)
