"""Run only synthetic Desktop suites. Invoke in a fresh interpreter with -I -B."""

from ipaddress import IPv4Address, ip_address
import os
from pathlib import Path
import socket
import sys
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SUITES = (
    "arp_listener listener_ui listener_traffic fdp port_fields adapters codebase_review desktop export_regressions "
    "gui_regressions network_regressions platform_info protocol_regressions protocols "
    "stability_review tap tap_compare tap_incidents tap_qos tap_sequences tap_snapshots "
    "tap_ui tap_watch terminal update_control updates"
).split()
INTEGRATION = {
    "test_windows_start_leaves_the_folder_before_scapy_loads",  # runs a child
    "test_windows_reports_the_free_space_and_where_the_window_is",
    "test_only_wired_cards_give_their_address",
    "test_exact_windows_queries_parse_in_powershell",
    "test_windows_has_every_link_property",
}


def fixtures(tests):
    for test in tests:
        if isinstance(test, unittest.TestSuite):
            yield from fixtures(test)
        elif test.id().split(".")[-1] not in INTEGRATION:
            yield test


def numeric(host, port, family=0, type=0, proto=0, flags=0):
    ip = ip_address(host)
    af = socket.AF_INET if ip.version == 4 else socket.AF_INET6
    if family not in (0, af):
        raise socket.gaierror("Fixture address family mismatch")
    address = (str(ip), port) if ip.version == 4 else (str(ip), port, 0, 0)
    return [(af, type or socket.SOCK_STREAM, proto, "", address)]


def main():
    os.environ["PINT_FLOW_OFFLINE"] = "1"
    os.environ.pop("PINT_TEST_IPERF3", None)
    sys.dont_write_bytecode = True
    attempts = []

    def guard(event, args):
        device = event == "open" and isinstance(args[0], (str, bytes)) and (
            os.fsdecode(args[0]).startswith("/dev/bpf"))
        if device or event.startswith("socket.") or event in {
            "subprocess.Popen", "os.system", "os.posix_spawn", "os.spawn",
            "os.fork", "os.forkpty", "os.exec", "os.startfile",
        }:
            attempts.append(event)
            raise RuntimeError("Offline check blocked " + event)

    sys.addaudithook(guard)
    sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
    chosen = sys.argv[1:] or SUITES
    if any(name not in SUITES for name in chosen) or "scapy" in sys.modules:
        raise SystemExit("Expected reviewed suites and a fresh interpreter.")
    with (patch("darkdetect.theme", return_value="Light"),
          patch.object(socket, "getaddrinfo", numeric),
          patch.object(socket, "gethostbyname", lambda host: str(IPv4Address(host))),
          patch.object(socket, "gethostname", return_value="fixture"),
          patch("psutil.net_if_addrs", return_value={}),
          patch("psutil.net_if_stats", return_value={}),
          patch("psutil.net_io_counters", return_value={}),
          patch("updater._mark_download")):
        from scapy.interfaces import conf, NetworkInterfaceDict
        conf.route_autoload = conf.route6_autoload = False
        with patch.object(NetworkInterfaceDict, "register_provider", lambda *_: None):
            from network import capture_backend
        if conf.ifaces or conf.ifaces.providers:
            raise SystemExit("Unexpected capture provider")
        tests = unittest.defaultTestLoader.loadTestsFromNames(["test_" + name for name in chosen])
        result = unittest.TextTestRunner().run(unittest.TestSuite(fixtures(tests)))
    if attempts or threading.active_count() != 1:
        raise SystemExit(f"Blocked operations {set(attempts)}, workers left {threading.active_count()-1}")
    print("No audited socket, DNS, BPF or child process operations. No workers left.")
    return int(not result.wasSuccessful() or not result.testsRun)


if __name__ == "__main__":
    raise SystemExit(main())
