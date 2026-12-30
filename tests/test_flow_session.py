"""Flow session and existing Desktop workbook, CSV and export panel integration."""

import csv
from datetime import datetime, timezone
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from openpyxl import load_workbook

from exporter import export_arp_xlsx, export_csv, export_xlsx
from gui.export_tab import ExportTab, _local
from gui.flow_tab import FlowTab
from network.flow_exchange import load, rows
from network.flow_path import Snapshot
from network.flow_records import Leg, Run
from session import SessionManager


def quick_test():
    context = dict(adapter="en7", switch="rack.invalid", switch_port="Gi1/2", vlan=20,
                   port_adapter="en7", port_observed_utc="2026-04-05T06:07:08Z",
                   switch_protocol="LLDP", verified=True, link_mbps=1000, dropin=0)
    return Run(adapter="en7", target="test.invalid", port=5201, status="partial", legs=[
        Leg(direction="upload", seconds=10, receiver_bytes=125_000_000,
            receiver_mbps=100.0, context=context, retransmits=0),
        Leg(direction="download", status="failed", warnings=["=untrusted\x00text"]),
    ])


def export_panel(session):
    panel = ExportTab.__new__(ExportTab)
    panel._state = SimpleNamespace(session=session, flow_busy=False)
    panel._tree = Mock()
    panel._tree.get_children.return_value = []
    panel._export_btn = Mock()
    panel._status = Mock()
    panel._result_label = Mock()
    session.register_listener(panel.refresh)
    return panel


def menu(value):
    control = Mock()
    control.set.side_effect = lambda selected: setattr(control.get, "return_value", selected)
    control.set(value)
    return control


class FlowSessionTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.session = SessionManager()
        self.panel = export_panel(self.session)

    def test_duplicate_clear_and_late_callbacks(self):
        old = self.session.generation
        notify = Mock()
        self.session.register_listener(notify)
        run = quick_test()
        self.assertTrue(self.session.add_flow([run], old))
        self.assertEqual(self.session.total_entries(), 1)
        notify.assert_called_once_with()
        with self.assertRaises(ValueError):
            self.session.add_flow([quick_test(), run], old)
        self.assertEqual(self.session.flow_runs, [run])
        notify.assert_called_once_with()
        self.session.clear()
        self.assertFalse(self.session.add_flow([run], old))
        self.assertFalse(self.session.has_data())
        self.assertEqual(notify.call_count, 2)
        self.panel._export_btn.configure.assert_called_with(state="disabled")
        self.assertTrue(self.session.add_flow([run], self.session.generation))

    def test_malformed_file_and_oversized_batch_leave_session_intact(self):
        run = quick_test()
        self.session.add_flow([run], self.session.generation)
        bad = self.folder / "bad.json"
        bad.write_text('{"schema":"pint.desktop.flow/1","runs":[')
        with self.assertRaises(ValueError):
            self.session.add_flow(load(bad), self.session.generation)
        with patch("network.flow_exchange.MAX_RUNS", 2), self.assertRaises(ValueError):
            self.session.add_flow([quick_test(), quick_test()], self.session.generation)
        self.assertEqual(self.session.flow_runs, [run])

    @patch("tkinter.messagebox.askyesno", side_effect=[False, True])
    def test_busy_empty_session_clear_notifies_stop_listener_only_on_confirmation(self, confirm):
        self.panel._state.flow_busy = True
        old = self.session.generation
        notify = Mock()
        self.session.register_listener(notify)
        self.panel._clear_session()
        notify.assert_not_called()
        self.panel._clear_session()
        self.assertIn("stop", confirm.call_args.args[1])
        notify.assert_called_once_with()
        self.assertFalse(self.session.add_flow([quick_test()], old))

    def test_export_panel_empty_flow_only_and_mixed_counts(self):
        self.panel.refresh()
        self.panel._export_btn.configure.assert_called_with(state="disabled")
        with patch("gui.export_tab.filedialog.asksaveasfilename") as choose:
            self.panel._do_export()
            choose.assert_not_called()
        self.session.add_flow([quick_test()], self.session.generation)
        self.panel._export_btn.configure.assert_called_with(state="normal")
        self.assertIn("1 Flow record", self.panel._status.configure.call_args.kwargs["text"])
        self.assertEqual(self.panel._tree.insert.call_args.kwargs["values"][1], "PiNT Flow")
        self.session.add_port_scan({"name": "switch.invalid"})
        self.session.add_ip_snapshot({"ip": "192.0.2.4"}, [])
        self.session.add_mdns_scan([{"friendly": "Printer"}])
        self.session.add_flow([quick_test()], self.session.generation)
        self.assertEqual(self.session.total_entries(), 5)
        status = self.panel._status.configure.call_args.kwargs["text"]
        for label in ("1 switch port", "1 IP snapshot", "1 mDNS scan", "2 Flow records"):
            self.assertIn(label, status)

    def test_flow_records_show_the_same_clock_as_the_other_rows(self):
        """Flow keeps UTC. In a British summer that would read an hour behind the rows around it."""
        run = quick_test()
        run.started = "2026-07-01T09:02:05.123456Z"
        self.session.add_flow([run], self.session.generation)
        here = datetime(2026, 7, 1, 9, 2, 5, tzinfo=timezone.utc).astimezone()
        self.assertEqual(self.panel._tree.insert.call_args.kwargs["values"][0], f"{here:%Y-%m-%d %H:%M:%S}")
        for odd in ("", "not a time", "0001-01-01T00:00:00Z"):
            self.assertIsInstance(_local(odd), str)
        self.assertEqual(_local("not a time"), "not a time")
        if hasattr(time, "tzset"):  # Windows has no way to pretend to be elsewhere.
            self.addCleanup(time.tzset)
            with patch.dict(os.environ, TZ="Europe/London"):
                time.tzset()
                self.assertEqual(_local(run.started), "2026-07-01 10:02:05")

    def test_non_flow_results_preserve_selected_run_and_details(self):
        tab = FlowTab.__new__(FlowTab)
        tab.session, tab._epoch = self.session, self.session.generation
        tab._selection, tab._history, tab._select = {}, menu("No results"), Mock()
        self.session.register_listener(tab._session_change)
        older, newer = quick_test(), quick_test()
        self.session.add_flow([older, newer], tab._epoch)
        self.assertIs(tab._selection[tab._history.get()], newer)
        tab._history.set(next(name for name, run in tab._selection.items() if run is older))
        tab._select.reset_mock()
        self.session.add_port_scan({"name": "switch.invalid"})
        self.session.add_ip_snapshot({"ip": "192.0.2.4"}, [])
        self.session.add_mdns_scan([{"friendly": "Printer"}])
        self.assertIs(tab._selection[tab._history.get()], older)
        tab._select.assert_not_called()
        newest = quick_test()
        self.session.add_flow([newest], tab._epoch)
        self.assertIs(tab._selection[tab._history.get()], newest)
        tab._select.assert_called_once_with()

    @patch("gui.flow_tab.path.snapshot")
    def test_lost_bind_requires_explicit_os_route(self, snapshot):
        tab = FlowTab.__new__(FlowTab)
        tab.state = SimpleNamespace(selected_iface="en7", flow_busy=False)
        tab._sources_stale = False
        tab._source, tab._bind = menu("Use OS route"), menu("Unavailable")
        tab._example_text = Mock()
        snapshot.return_value = Snapshot("en7", ("192.0.2.7",), True)
        tab._refresh_sources()
        self.assertEqual(tab._source.get(), "192.0.2.7")
        snapshot.return_value = Snapshot("en7", (), False)
        tab._refresh_sources()
        tab._source.configure.assert_called_with(values=["Unavailable", "Use OS route"])
        self.assertEqual(tab._source.get(), "Unavailable")
        tab._parent, tab._binary, tab.session = Mock(), Mock(), self.session
        tab._pending, tab._review, tab._view = "", None, "Client"
        tab._closing = False
        tab._say, tab._launch = Mock(), Mock()
        # Exercise the picker with a fictional enabled iPerf3 page only.
        with patch("gui.flow_tab.engine") as ui_engine:
            ui_engine.offline.return_value = False
            tab._begin()
        tab._launch.assert_not_called()
        self.assertIn("Use OS route", tab._say.call_args.args[0])
        tab._source.set("Use OS route")
        tab._refresh_sources()
        self.assertEqual(tab._source.get(), "Use OS route")
        tab.state.selected_iface = None
        tab._refresh_sources(reset=True)
        tab._source.configure.assert_called_with(values=["Use OS route"])
        self.assertEqual(tab._source.get(), "Use OS route")

    def test_workbook_round_trip_empty_flow_only_and_mixed(self):
        base = ["Port Scans", "IP Snapshots", "mDNS Discoveries"]
        path = self.folder / "session.xlsx"
        export_xlsx(self.session, path)
        book = load_workbook(path)
        self.assertEqual(book.sheetnames, base)
        book.close()
        run = quick_test()
        self.session.add_flow([run], self.session.generation)
        with patch("gui.export_tab.filedialog.asksaveasfilename", return_value=str(path)):
            self.panel._do_export()
        book = load_workbook(path)
        self.assertEqual(book.sheetnames, [*base, "PiNT Flow"])
        self.assertEqual(book["PiNT Flow"].max_row, 3)
        book.close()

        self.session.add_port_scan({"name": "different.invalid", "port": "Gi9"}, adapter="en99")
        self.session.add_ip_snapshot({"ip": "192.0.2.7"}, [])
        self.session.add_mdns_scan([{"friendly": "Printer"}])
        self.session.add_flow([Run(adapter="wifi", legs=[Leg(direction="upload",
                               sender_mbps=7.5, seconds=5)])], self.session.generation)
        export_xlsx(self.session, path)
        book = load_workbook(path)
        self.addCleanup(book.close)
        self.assertEqual(book.sheetnames, [*base, "PiNT Flow"])
        self.assertEqual(book["Port Scans"]["C2"].value, "different.invalid")
        self.assertEqual(book["mDNS Discoveries"]["C2"].value, "Printer")
        sheet = book["PiNT Flow"]
        header, *data = sheet.iter_rows()
        upload, failed, wifi = (dict(zip((h.value for h in header), row)) for row in data)
        self.assertEqual(upload["Run ID"].value, failed["Run ID"].value)
        for column, expected in (("Receiver Mbps", 100), ("Received bytes", 125_000_000),
                                 ("Seconds", 10), ("Drops in", 0), ("VLAN", 20)):
            self.assertEqual(upload[column].data_type, "n")
            self.assertEqual(upload[column].value, expected)
        self.assertEqual(upload["Switch"].value, "rack.invalid")
        self.assertEqual(upload["Port"].value, "Gi1/2")
        self.assertEqual(upload["Adapter"].value, "en7")
        self.assertEqual(failed["State"].value, "failed")
        self.assertEqual(failed["Run state"].value, "partial")
        self.assertEqual(failed["Warnings"].data_type, "s")
        self.assertNotIn("\x00", failed["Warnings"].value)
        self.assertIsNone(failed["Receiver Mbps"].value)
        self.assertEqual(wifi["Sender estimate Mbps"].value, 7.5)
        self.assertIsNone(wifi["Switch"].value)
        self.assertIsNone(wifi["Receiver Mbps"].value)

    def test_port_csv_and_pint_live_arp_stay_separate(self):
        self.session.add_port_scan(
            {"name": "=untrusted", "port": "Gi1", "ip": "192.0.2.42"},
            adapter="en99", observed_at="2026-04-05T06:11:12Z")
        self.session.add_flow([quick_test()], self.session.generation)
        path = self.folder / "ports.csv"
        export_csv(self.session, path)
        with path.open(encoding="utf-8", newline="") as file:
            headings, row = csv.reader(file)
        self.assertEqual(headings, ["Timestamp", "Protocol", "Switch", "Port",
                                    "Model / Description", "Advertised IP", "VLAN",
                                    "Adapter", "Observed UTC"])
        self.assertEqual(len(row), len(headings))
        self.assertEqual(row[5:], ["192.0.2.42", "Unknown", "en99", "2026-04-05T06:11:12Z"])
        self.assertEqual(row[2], "'=untrusted")
        self.assertNotIn("test.invalid", row)
        arp = self.folder / "arp.xlsx"
        export_arp_xlsx([dict(ip="192.0.2.8", mac="02:00:00:00:00:01")], arp)
        book = load_workbook(arp)
        self.addCleanup(book.close)
        self.assertEqual(book.sheetnames, ["ARP"])
        self.assertEqual(tuple(next(book["ARP"].values)), ("IP Address", "MAC Address", "Hostname"))

    def test_simulated_client_keeps_placeholders_out_of_reports(self):
        sample = Path(__file__).parent / "fixtures/flow-04-offline-example.json"
        run, = load(sample)
        self.session.add_flow([run], self.session.generation)
        self.assertEqual(run.native["config"]["host"], "127.0.0.1")
        report = self.folder / "memory.xlsx"
        export_xlsx(self.session, report)
        book = load_workbook(report)
        self.addCleanup(book.close)
        for output in (rows([run]), rows([run], redacted=True), book["PiNT Flow"].values):
            fields, upload, download = output
            for row, count in ((upload, 250000), (download, 248750)):
                self.assertEqual(row[fields.index("Received bytes")], count)
                self.assertEqual(row[fields.index("Origin")], "SIMULATED")
                self.assertEqual(row[fields.index("Run state")], "simulated")
                self.assertFalse(row[fields.index("Endpoint")])
                self.assertIsNone(row[fields.index("Test port")])

    def test_simulated_group_is_labelled_without_imagined_leg(self):
        group = Run(origin="Flow group", native={"schema": "network.group/1", "source": "simulated"})
        for redacted in (False, True):
            fields, row = rows([group], redacted)
            self.assertIn("SIMULATED", row[fields.index("Origin")])
            self.assertIn("group", row[fields.index("Origin")])
            self.assertIsNone(row[fields.index("Receiver Mbps")])
