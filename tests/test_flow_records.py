"""Fictional offline iPerf3 reports, deliberately separate from live runs."""

import csv
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from network import flow_exchange as exchange
from network.flow_records import Leg, Run, parse_interval, parse_leg


def report(reverse=False):
    return {
        "start": {
            "version": "iperf 3.17.1",
            "connected": [{"local_host": "192.0.2.1", "remote_host": "192.0.2.2",
                           "local_port": 54321, "remote_port": 5201}],
            "test_start": {"protocol": "TCP", "reverse": int(reverse), "bidir": 0},
            "timestamp": {"timesecs": 1704067200},
        },
        "end": {
            "streams": [{"receiver": {"bytes": 125_000_000, "seconds": 10}}],
            "sum_received": {"bytes": 125_000_000, "seconds": 10, "sender": True,
                             "bits_per_second": 1},
            "sum_sent": {"bytes": 130_000_000, "seconds": 10, "retransmits": 3},
        },
    }


def streamed():
    doc = report(reverse=True)
    interval = {"start": 1, "end": 2, "seconds": 1, "bytes": 8_000_000, "sender": False}
    return [json.dumps({"event": event, "data": data}) for event, data in (
        ("start", doc["start"]),
        ("interval", {"sum": dict(interval, omitted=True)}),
        ("interval", {"sum": interval}),
        ("end", doc["end"]),
    )]


class StockTests(unittest.TestCase):
    def test_decimal_receiver_actual_time_never_add_streams(self):
        leg = parse_leg(json.dumps(report()))
        self.assertEqual((leg.receiver_mbps, leg.receiver_bytes, leg.seconds),
                         (100, 125_000_000, 10))
        self.assertEqual((leg.retransmits, leg.sender_mbps), (3, None))
        self.assertEqual(leg.started, "2024-01-01T00:00:00Z")
        self.assertEqual((leg.local, leg.remote), ("192.0.2.1", "192.0.2.2"))
        self.assertEqual(leg.intervals, [])
        self.assertIsNone(parse_interval(leg.raw))
        with self.assertRaises(ValueError):
            parse_leg(leg.raw, "download")

    def test_unavailable_tcp_retransmits_preserve_receiver_measurement(self):
        doc = report(reverse=True)
        doc["end"]["sum_sent"]["retransmits"] = -1
        leg = parse_leg(json.dumps(doc))
        self.assertEqual((leg.receiver_mbps, leg.retransmits), (100, None))
        doc["end"]["sum_sent"]["retransmits"] = -2
        with self.assertRaises(ValueError):
            parse_leg(json.dumps(doc))

    def test_sender_only_and_missing_metrics(self):
        doc = report()
        doc["end"]["sum_received"] = {"bytes": 0, "seconds": 0}
        leg = parse_leg(json.dumps(doc))
        self.assertEqual((leg.sender_bytes, leg.sender_mbps), (130_000_000, 104))
        self.assertIsNone(leg.receiver_mbps)
        self.assertIsNone(leg.receiver_bytes)
        self.assertIn("sender estimate", exchange.summary(Run(legs=[leg])))
        doc["end"]["sum_sent"] = {"bytes": 20}
        unknown = parse_leg(json.dumps(doc))
        self.assertIsNone(unknown.sender_mbps)
        self.assertIsNone(unknown.seconds)
        self.assertEqual(unknown.status, "failed")

    def test_stream_final_and_omitted_intervals(self):
        lines = streamed()
        self.assertIsNone(parse_interval(lines[1]))
        self.assertEqual(parse_interval(lines[2]), (1, 2, 64))
        raw = "\r\n".join(lines)
        leg = parse_leg(raw)
        self.assertEqual(leg.direction, "download")
        self.assertEqual(leg.receiver_mbps, 100)
        self.assertEqual(leg.raw, raw)
        self.assertEqual([s["omitted"] for s in leg.intervals], [True, False])
        self.assertEqual(leg.intervals[1]["role"], "receiver")

    def test_udp_receiver_loss_jitter_and_missing_percentage(self):
        doc = report()
        doc["start"]["test_start"]["protocol"] = "UDP"
        rx = dict(bytes=500_000, seconds=4, sender=False, packets=20,
                  lost_packets=1, jitter_ms=0.25)
        doc["end"]["sum_received"] = rx
        leg = parse_leg(json.dumps(doc))
        self.assertEqual((leg.receiver_mbps, leg.loss_percent, leg.jitter_ms), (1, 5, 0.25))
        self.assertIsNone(leg.retransmits)
        rx.update(lost_packets=21)
        with self.assertRaises(ValueError):
            parse_leg(json.dumps(doc))

    def test_udp_reported_loss_uses_sender_total_when_counts_differ(self):
        doc = report()
        doc["start"]["test_start"]["protocol"] = "UDP"
        doc["end"]["sum_sent"]["packets"] = 100
        rx = doc["end"]["sum_received"]
        rx.update(packets=90, lost_packets=10, lost_percent=10)
        leg = parse_leg(json.dumps(doc))
        self.assertEqual((leg.packets, leg.lost_packets, leg.loss_percent), (90, 10, 10))
        text = exchange.summary(Run(protocol="UDP", legs=[leg]))
        self.assertIn("10.00% UDP loss", text)
        self.assertIn("10 packets lost", text)
        self.assertNotIn("10/90", text)
        rx.update(packets=0, lost_packets=0, lost_percent=0, bytes=0)
        self.assertIsNone(parse_leg(json.dumps(doc)).loss_percent)

    def test_legacy_udp_sum_uses_sent_bytes_in_both_directions(self):
        for reverse in (False, True):
            with self.subTest(reverse=reverse):
                doc = report(reverse=reverse)
                doc["start"]["test_start"]["protocol"] = "UDP"
                doc["end"] = {"sum": dict(bytes=500_000, seconds=4, sender=not reverse,
                                          packets=20, lost_packets=1, jitter_ms=0.25)}
                leg = parse_leg(json.dumps(doc))
                self.assertEqual(leg.sender_mbps, 1)
                self.assertIsNone(leg.receiver_mbps)
                self.assertIsNone(leg.loss_percent)
                self.assertIsNone(leg.jitter_ms)

    def test_reverse_server_receiver_placeholder_is_not_zero_throughput(self):
        doc = report(reverse=True)
        doc["end"]["sum_received"].update(bytes=0, bits_per_second=0)
        self.assertEqual(parse_leg(json.dumps(doc)).receiver_mbps, 0)
        doc["start"]["accepted_connection"] = {"host": "192.0.2.2"}
        leg = parse_leg(json.dumps(doc))
        self.assertEqual((leg.role, leg.direction, leg.sender_mbps), ("server", "download", 104))
        self.assertIsNone(leg.receiver_mbps)
        self.assertIsNone(leg.receiver_bytes)
        self.assertIn("Receiver throughput unavailable.", leg.warnings)

    def test_no_single_socket_claim_for_multiple_sources(self):
        doc = report()
        first, = doc["start"]["connected"]
        doc["start"]["connected"].append(dict(first, local_host="192.0.2.3"))
        self.assertFalse(parse_leg(json.dumps(doc)).local)

    def test_malformed_truncated_unsupported_and_duplicate_events(self):
        lines = streamed()
        for raw in ("", "[]", '{"start":{}, "start":{}}', '{"n":1e999}',
                    '{"v":NaN}', "\n".join(lines[:-1]), "\n".join(lines)[:-1],
                    "\n".join(lines + lines), json.dumps(dict(report(), error="failed"))):
            with self.subTest(raw=raw[:40]), self.assertRaises(ValueError):
                parse_leg(raw)
        for key, value in (("seconds", -2), ("bytes", True), ("bytes", 1.5),
                           ("bytes", 2**64), ("bits_per_second", "unknown")):
            doc = report()
            doc["end"]["sum_received"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                parse_leg(json.dumps(doc))
        doc = report()
        doc["start"]["test_start"]["bidir"] = 1
        with self.assertRaises(ValueError):
            parse_leg(json.dumps(doc))


class ExchangeTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "result.json"
        up = parse_leg(json.dumps(report()))
        up.context = dict(verified=True, switch="=secret", switch_port="A7", vlan=42,
                          switch_protocol="LLDP", adapter="wired", port_adapter="wired",
                          port_observed_utc="2024-01-01T00:00:00Z", dropin=3, dropout=0,
                          offset_s=0.125)
        self.run = Run(target="server.invalid", adapter="wired", port=5201, status="partial",
                       warnings=["@warning"], settings={"path": "/private/engine"},
                       legs=[up, Leg(direction="download", status="expired",
                                     context={"link_changed": True})])

    def test_no_resolution_execution_or_repeat_settings_on_import(self):
        with patch("socket.getaddrinfo") as dns, patch("subprocess.Popen") as spawn:
            self.path.write_text(json.dumps(report()), encoding="utf-16")
            imported, = exchange.load(self.path)
            self.assertEqual(imported.origin, "Stock iPerf3")
            self.assertEqual(imported.port, 5201)
            self.assertEqual(imported.settings, {})
            self.path.write_text(json.dumps(report(), indent=2), encoding="utf-8-sig")
            self.assertEqual(exchange.load(self.path)[0].id, imported.id)
            self.path.write_text("\n".join(streamed()), encoding="utf-8")
            self.assertEqual(exchange.load(self.path)[0].legs[0].direction, "download")
            dns.assert_not_called()
            spawn.assert_not_called()

    def test_stock_server_observation(self):
        doc = report()
        doc["start"]["accepted_connection"] = {"host": "192.0.2.2"}
        self.path.write_text(json.dumps(doc))
        server, = exchange.load(self.path)
        self.assertEqual(server.legs[0].role, "server")
        self.assertEqual((server.target, server.port), ("192.0.2.1", 54321))

    def test_incomplete_totals_cannot_create_an_imported_run(self):
        doc = report()
        doc["end"] = {"sum_received": {"bytes": 10}}
        self.path.write_text(json.dumps(doc))
        with self.assertRaises(ValueError):
            exchange.load(self.path)

    def test_import_and_save_require_complete_port_evidence(self):
        context = self.run.legs[0].context
        exchange.save_json(self.path, [self.run])
        doc = json.loads(self.path.read_text())
        for key in ("vlan", "port_adapter", "switch_protocol", "port_observed_utc", "switch"):
            orphan = dict(adapter="wired", verified=False)
            orphan[key] = context[key]
            doc["runs"][0]["legs"][0]["context"] = orphan
            self.path.write_text(json.dumps(doc))
            with self.assertRaises(ValueError):
                exchange.load(self.path)
            self.run.legs[0].context = orphan
            with self.assertRaises(ValueError):
                exchange.save_json(self.path, [self.run])
        for changes in (dict(port_adapter="other"), dict(switch_port=" "), dict(port_observed_utc=""),
                        dict(switch="", switch_protocol="FDP")):
            self.run.legs[0].context = dict(context, **changes)
            with self.assertRaises(ValueError):
                exchange.save_json(self.path, [self.run])
        self.run.legs[0].context = dict(context, switch="")
        exchange.save_json(self.path, [self.run])
        self.assertEqual(exchange.load(self.path)[0].legs[0].context["switch_protocol"], "LLDP")

    def test_fdp_path_evidence_survives_roundtrip_and_respects_redaction(self):
        self.run.legs[0].context["switch_protocol"] = "FDP"
        exchange.save_json(self.path, [self.run])
        loaded, = exchange.load(self.path)
        self.assertEqual(loaded.legs[0].context["switch_protocol"], "FDP")
        self.assertIn("FDP", exchange.summary(loaded))
        self.assertNotIn("FDP", exchange.summary(loaded, redacted=True))
        self.run.legs[0].context["switch_protocol"] = "mDNS"
        with self.assertRaises(ValueError):
            exchange.save_json(self.path, [self.run])

    def test_partial_summary_roundtrip(self):
        exchange.save_json(self.path, [self.run])
        saved = self.path.read_text()
        self.assertNotIn("/private/engine", saved)
        self.assertNotIn('"raw"', saved)
        imported, = exchange.load(self.path)
        self.assertEqual(imported.origin, "Desktop import")
        self.assertEqual(imported.id, self.run.id)
        self.assertEqual(imported.status, "partial")
        self.assertEqual(imported.legs[0].context, self.run.legs[0].context)
        self.assertEqual(imported.legs[1].status, "expired")
        self.assertFalse(imported.settings)
        self.assertFalse(imported.legs[0].raw)

    def test_strict_desktop_validation_and_limits(self):
        exchange.save_json(self.path, [self.run])
        saved = self.path.read_text()
        for scenario in ("units", "schema", "duplicate", "rate", "context", "settings"):
            doc = json.loads(saved)
            run = doc["runs"][0]
            if scenario in ("units", "schema"):
                doc[scenario] = "unknown"
            elif scenario == "duplicate":
                doc["runs"].append(run)
            elif scenario == "rate":
                run["legs"][0]["receiver_mbps"] *= 2
            elif scenario == "context":
                run["legs"][0]["context"]["port_adapter"] = "wifi"
            else:
                run["settings"] = {"path": "evil.exe"}
            self.path.write_text(json.dumps(doc))
            with self.subTest(scenario=scenario), self.assertRaises(ValueError):
                exchange.load(self.path)
        with patch.object(exchange, "MAX_FILE", 10), self.assertRaises(ValueError):
            exchange.load(self.path)

    def test_summary_distinguishes_small_udp_loss_from_zero(self):
        for redacted in (True, False):
            for lost, expected in ((1, "<0.01%"), (0, "0.00%"), (10, "0.01%")):
                leg = Leg(direction="upload", protocol="UDP", packets=100_000, lost_packets=lost,
                          loss_percent=lost / 1000)
                text = exchange.summary(Run(legs=[leg], protocol="UDP"), redacted=redacted)
                self.assertIn(expected + " UDP loss", text)
                self.assertIn("1 packet lost" if lost == 1 else f"{lost} packets lost", text)

    def test_copy_csv_and_redaction(self):
        text = exchange.summary(self.run)
        for piece in ("100.00 Mbps receiver", "A7", "LLDP", "path verified", "link changed",
                      "Download", "expired", "3 interface drops in"):
            self.assertIn(piece, text)
        exchange.save_csv(self.path, [self.run])
        with self.path.open(encoding="utf-8-sig", newline="") as file:
            up, down = csv.DictReader(file)
        self.assertEqual(up["Switch"], "'=secret")
        self.assertEqual(up["Warnings"], "'@warning")
        self.assertEqual(up["Run ID"], down["Run ID"])
        self.assertFalse(down["Receiver Mbps"])
        exchange.save_csv(self.path, [self.run], redacted=True)
        redacted = self.path.read_text() + exchange.summary(self.run, redacted=True)
        for piece in ("secret", "wired", "192.0.2", "server.invalid", "A7", "LLDP",
                      "@warning", "2024-01", self.run.id, "5201", "engine"):
            self.assertNotIn(piece, redacted)
        self.assertIn("100.00 Mbps receiver", redacted)

    def test_two_results_never_sum_and_groups_do_not_manufacture_legs(self):
        self.run.legs[1] = parse_leg(json.dumps(report(reverse=True)))
        text = exchange.summary(self.run)
        self.assertEqual(text.count("100.00 Mbps"), 2)
        self.assertNotIn("200.00 Mbps", text)
        group = Run(origin="Flow group", native={"schema": "network.group/1"})
        columns, values = exchange.rows([group])
        self.assertEqual(len(columns), len(values))
        self.assertEqual(values[columns.index("Origin")], "Flow group")
        self.assertIsNone(values[columns.index("Receiver Mbps")])
        with self.assertRaises(ValueError):
            exchange.save_json(self.path, [group])
