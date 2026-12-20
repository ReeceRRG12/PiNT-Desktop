"""Opt-in Desktop client interoperability with an independent stock listener."""
from contextlib import contextmanager
from dataclasses import replace
import ipaddress
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from uuid import uuid4

import psutil

from network import flow_engine, flow_exchange, flow_native
from network.flow_jobs import Job, Plan, prepare
from network.flow_path import Attachment


@contextmanager
def stock_server(engine, address, one_off):
    """Wait for an owned local TCP socket without consuming a one-off session."""
    ip = ipaddress.ip_address(address)
    if not ip.is_loopback:
        raise ValueError("Loopback tests only.")
    with socket.socket(socket.AF_INET if ip.version == 4 else socket.AF_INET6) as reserve:
        reserve.bind((address, 0))
        port = reserve.getsockname()[1]
    args = [engine.path, "-s", f"-{ip.version}", "-B", address, "-p", str(port)]
    if one_off:
        args.append("-1")
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as server:
        try:
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and server.poll() is None:
                if flow_engine._socket_state(server.pid, ip, port)[0] == "ready":
                    yield port
                    return
                time.sleep(0.05)
            raise RuntimeError("Cannot verify the stock server on loopback.")
        finally:
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=1)


@unittest.skipUnless(os.environ.get("PINT_TEST_IPERF3"), "Opt in with a trusted PINT_TEST_IPERF3 path")
class StockServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = flow_engine.probe(os.environ["PINT_TEST_IPERF3"])

    def exercise(self, address="127.0.0.1", one_off=False, cancel=False, final_only=False, **profile):
        names = [name for name, rows in psutil.net_if_addrs().items()
                 if any(row.address == address for row in rows)]
        if len(names) != 1:
            self.skipTest("A unique local loopback adapter is required.")
        iface = names[0]
        engine = replace(self.engine, stream=False) if final_only else self.engine
        self.directions, self.points = [], []

        def report(event, value):
            if event == "direction":
                self.directions.append(value)
            if event == "interval":
                self.points.append(value)

        job = Job(engine, iface, Attachment(), report)
        with stock_server(engine, address, one_off) as port:
            plan = Plan(host=address, port=port, source=address, seconds=2 if cancel else 1,
                        interval=0.25, **profile)
            review, = prepare(engine, iface, plan)
            self.assertEqual(review.route, address)
            timer = threading.Timer(0.5, job.cancel)
            if cancel:
                timer.start()
            try:
                return job.client(review, str(uuid4()))
            finally:
                if cancel:
                    timer.cancel()
                    timer.join()

    def check_exports(self, record, name):
        # Optional separate test evidence for offline validation in standalone Flow.
        folder = os.environ.get("PINT_TEST_FLOW_EXPORTS")
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tempfile.mkdtemp(dir=folder, prefix=name + "-") if folder else tmp)
            flow_exchange.save_json(output / "desktop.json", [record])
            flow_exchange.save_csv(output / "desktop.csv", [record])
            flow_native.save_native(output / "native.json", record)
            for file in ("desktop.json", "native.json"):
                restored, = flow_exchange.load(output / file)
                self.assertEqual((restored.id, restored.status), (record.id, record.status))
                self.assertEqual(restored.legs[0].receiver_bytes, record.legs[0].receiver_bytes)

    def test_sequential_upload_and_reverse(self):
        record = self.exercise()
        self.assertEqual(record.status, "completed", [leg.warnings for leg in record.legs])
        self.assertEqual(self.directions, ["upload", "download"])
        self.assertEqual([leg.direction for leg in record.legs], self.directions)
        self.assertNotEqual(record.legs[0].raw, record.legs[1].raw)
        if self.engine.stream:
            self.assertTrue(self.points)
        for leg in record.legs:
            self.assertTrue(leg.context["verified"])
            self.assertEqual((leg.local, leg.remote), ("127.0.0.1", "127.0.0.1"))
            self.assertGreater(leg.receiver_bytes, 0)
            self.assertAlmostEqual(leg.receiver_mbps, 8 * leg.receiver_bytes / leg.seconds / 1e6)
        self.check_exports(record, "quick")

    def test_one_off_preserves_upload(self):
        record = self.exercise(one_off=True)
        self.assertEqual(record.status, "partial", [leg.warnings for leg in record.legs])
        self.assertEqual(self.directions, ["upload", "download"])
        upload, download = record.legs
        self.assertGreater(upload.receiver_bytes, 0)
        self.assertEqual(download.status, "failed")
        self.assertIsNone(download.receiver_mbps)
        self.check_exports(record, "partial")

    def test_stop_during_upload_suppresses_reverse(self):
        record = self.exercise(cancel=True)
        self.assertEqual(self.directions, ["upload"])
        self.assertEqual(record.status, "cancelled")
        self.assertEqual(record.legs[0].status, "cancelled")

    def test_rate_limited_udp_final_only(self):
        record = self.exercise(protocol="UDP", direction="upload", streams=1, rate=1, final_only=True)
        self.check_udp(record)
        self.check_exports(record, "udp")

    def test_parallel_udp_transfer_or_known_windows_server_timeout(self):
        record = self.exercise(protocol="UDP", direction="upload", streams=2, rate=1, final_only=True)
        leg, = record.legs
        # Stock Cygwin can stall on the second stream. Only the known timeout
        # is acceptable here. The single-stream transfer above must still pass.
        if (os.name == "nt" and self.engine.version == "3.22.2"
                and Path(self.engine.path).with_name("cygwin1.dll").is_file()
                and leg.status == "expired"):
            self.assertEqual(record.status, "failed")
            self.assertIn("Test timed out.", leg.warnings)
            self.assertIn("one UDP stream", flow_exchange.summary(record))
            self.assertFalse(leg.context["verified"])
            self.assertIsNone(leg.receiver_mbps)
            self.assertIsNone(leg.receiver_bytes)
            self.assertEqual(self.directions, ["upload"])
            print("Windows parallel UDP timed out. Verified warning and absence of a measurement.")
            return
        self.check_udp(record)

    def check_udp(self, record):
        self.assertEqual(record.status, "completed", [leg.warnings for leg in record.legs])
        self.assertEqual(self.points, [])
        leg, = record.legs
        self.assertGreater(leg.receiver_bytes, 0)
        self.assertIsNotNone(leg.jitter_ms)
        self.assertIsNotNone(leg.loss_percent)

    @unittest.skipUnless(socket.has_ipv6, "No IPv6 support")
    def test_ipv6_reverse_only(self):
        record = self.exercise(address="::1", direction="download", protocol="UDP", rate=1)
        self.assertEqual(self.directions, ["download"])
        self.assertEqual(record.status, "completed", [leg.warnings for leg in record.legs])
        self.assertTrue(record.legs[0].context["verified"])
        self.assertGreater(record.legs[0].receiver_bytes, 0)
