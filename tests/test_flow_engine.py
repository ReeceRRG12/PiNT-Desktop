"""Offline process tests, plus opt-in stock tests on private loopback ports."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, call, patch

import psutil

from network import flow_engine as engine


OPTIONS = frozenset("-c -s -1 -p -t -4 -6 -B -J -R -P -u -b -i --forceflush --json-stream".split())
STANDARD = engine.Engine("/trusted/iperf3", "3.17", True, OPTIONS)


def client(binary=STANDARD, **overrides):
    settings = dict(target="192.0.2.2", port=5201, source="192.0.2.1",
                    direction="upload", protocol="TCP", seconds=5,
                    streams=1, rate_mbps=1, interval=1)
    return engine.client_args(binary, **(settings | overrides))


class WindowsStopTests(unittest.TestCase):
    def test_stopping_without_a_console_is_not_an_error(self):
        """Python 3.11 raises SystemError when a windowed build sends CTRL_BREAK."""
        for name in ("CREATE_NO_WINDOW", "CREATE_NEW_PROCESS_GROUP"):
            self.enterContext(patch.object(subprocess, name, 0, create=True))
        self.enterContext(patch.object(signal, "CTRL_BREAK_EVENT", 1, create=True))
        for error in (SystemError("<built-in function kill> returned a result with an exception set"),
                      OSError(6, "The handle is invalid")):
            stop, close_job = threading.Event(), Mock()
            process = Mock(stdout=io.BytesIO(), stderr=io.BytesIO(), returncode=1)
            process.send_signal.side_effect = error

            def poll():
                stop.set()  # Press Stop once the test is running.
                return 1 if process.send_signal.called else None
            process.poll = poll
            with self.subTest(error=error), patch.object(engine.os, "name", "nt"), patch.object(
                    engine, "offline", return_value=False), patch.object(
                    engine, "_windows_job", return_value=close_job), patch.object(
                    subprocess, "Popen", return_value=process):
                outcome = engine.run(["iperf3.exe"], stop, 5, None)
            self.assertEqual((outcome.status, outcome.message), ("cancelled", "Stopped."))
            close_job.assert_called_once_with()


class GroupStopTests(unittest.TestCase):
    """iPerf3 can exit by itself between the 0.4 second wait and the forced stop."""

    def stop(self, error, running=False):
        """Press Stop on a stand-in process whose group refuses the forced stop."""
        stop, group = threading.Event(), Mock(side_effect=[None, error])
        process = Mock(pid=4321, stdout=io.BytesIO(), stderr=io.BytesIO(), returncode=1)
        process.wait.side_effect = [subprocess.TimeoutExpired("iperf3", 0.4), None]

        def poll():
            stop.set()
            finished = process.kill.called if running else group.call_count == 2
            return 1 if finished else None
        process.poll = poll
        with patch.object(engine.os, "name", "posix"), patch.object(
                engine.os, "killpg", group, create=True), patch.object(
                signal, "SIGKILL", 9, create=True), patch.object(
                engine, "offline", return_value=False), patch.object(
                subprocess, "Popen", return_value=process):
            outcome = engine.run(["iperf3"], stop, 5, None)
        self.assertEqual(group.call_args_list, [call(4321, signal.SIGINT), call(4321, 9)])
        self.assertEqual((outcome.status, outcome.message), ("cancelled", "Stopped."))
        return process

    def test_exit_just_before_the_forced_stop_is_still_cancelled(self):
        for error in (ProcessLookupError(3, "No such process"),
                      PermissionError(1, "Operation not permitted")):
            with self.subTest(error=error):
                self.stop(error).kill.assert_not_called()

    def test_refused_group_still_stops_a_running_process(self):
        process = self.stop(PermissionError(1, "Operation not permitted"), running=True)
        process.kill.assert_called_once_with()
        process.wait.assert_called_with(timeout=1)

    @unittest.skipIf(os.name == "nt", "Windows stops a job, not a process group.")
    def test_real_process_that_has_just_exited_is_collected(self):
        with subprocess.Popen(script("pass"), start_new_session=True) as child:
            deadline = time.monotonic() + 5
            while psutil.Process(child.pid).status() != psutil.STATUS_ZOMBIE:
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.01)
            checks = []

            def poll():
                checks.append(True)
                return None if len(checks) == 1 else child.poll()
            late = Mock(pid=child.pid, poll=poll)
            late.wait.side_effect = subprocess.TimeoutExpired("iperf3", 0.4)
            engine._shutdown(late, None)
            self.assertEqual(child.returncode, 0)
            late.kill.assert_not_called()


class CommandTests(unittest.TestCase):
    def test_packaged_discovery_only_uses_private_engine(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(
                sys, "frozen", True, create=True), patch.object(
                sys, "_MEIPASS", tmp, create=True), patch.object(engine, "run") as run:
            for system, filename in (("darwin", "iperf3"), ("win32", "iperf3.exe")):
                with self.subTest(system=system), patch.object(sys, "platform", system):
                    path = Path(tmp) / "engine" / filename
                    self.assertEqual(engine.discover(), str(path))
                    with self.assertRaisesRegex(ValueError, "Bundled iPerf3"):
                        engine.probe(engine.discover())
            run.assert_not_called()

    @unittest.skipIf(os.name == "nt", "Creating symlinks can require Windows privileges")
    def test_bundled_symlink_cannot_launch_an_external_program(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(
                sys, "frozen", True, create=True), patch.object(
                sys, "_MEIPASS", tmp, create=True), patch.object(engine, "run") as run:
            path = Path(engine.bundled_path())
            path.parent.mkdir()
            path.symlink_to(sys.executable)
            with self.assertRaisesRegex(ValueError, "Bundled iPerf3"):
                engine.probe(engine.discover())
            run.assert_not_called()

    def test_device_binding_requires_capability_and_explicit_source(self):
        capable = engine.Engine("/trusted/iperf3", "3.22.2", True, OPTIONS | {"--bind-dev"})
        for direction in ("upload", "download"):
            args = client(capable, device="en0", direction=direction)
            self.assertEqual(args[args.index("--bind-dev") + 1], "en0")
            self.assertEqual(args[args.index("-B") + 1], "192.0.2.1")
        self.assertNotIn("--bind-dev", client(capable, source=""))
        with self.assertRaisesRegex(ValueError, "does not support --bind-dev"):
            client(device="en0")
        for change in (dict(source="", device="en0"), dict(device="--help"),
                       dict(device="en0 -R"), dict(device="a" * 16)):
            with self.assertRaises(ValueError):
                client(capable, **change)

    def test_discovery_never_executes_or_searches_current_directory(self):
        with patch.object(engine, "_executable", return_value=False), patch.object(
                subprocess, "Popen") as spawn:
            self.assertEqual(engine.discover(), "")
        spawn.assert_not_called()
        for path in ("", "iperf3", "//server/share/iperf3.exe"):
            with self.assertRaisesRegex(ValueError, "trusted"):
                engine.probe(path)

    def test_bounded_version_and_help(self):
        version = engine.Outcome("completed", stdout="iperf 3.17.2 (cJSON 1.7.15)\n")
        help_text = engine.Outcome("completed", stdout="-c, --client\n-s -p -t -J --json-stream-full-output")
        with patch.object(engine, "run", side_effect=[version, help_text]) as run:
            binary = engine.probe(sys.executable)
        self.assertEqual(binary.version, "3.17.2")
        self.assertFalse(binary.stream)
        self.assertEqual([call.args[0] for call in run.call_args_list],
                         [[sys.executable, "--version"], [sys.executable, "--help"]])
        self.assertTrue(all(call.args[2] == 3 for call in run.call_args_list))
        self.assertEqual(client(binary, source=""),
                         [sys.executable, "-c", "192.0.2.2", "-p", "5201", "-t", "5", "-J"])
        for change in (dict(direction="download"), dict(interval=0.2), dict(streams=2),
                       dict(source="192.0.2.1"), dict(protocol="UDP")):
            with self.assertRaisesRegex(ValueError, "does not support"):
                client(binary, **({"source": ""} | change))

    def test_incompatible_versions_and_dependencies(self):
        for result, reason in [(engine.Outcome("completed", stderr="iperf version 2.1.8"), "iPerf2"),
                               (engine.Outcome("completed", stdout="iperf3 imitation"), "identify"),
                               (engine.Outcome("completed", stdout="iperf 3.10"), "JSON"),
                               (engine.Outcome("expired", "Test timed out."), "timed out")]:
            with patch.object(engine, "run", return_value=result), self.assertRaisesRegex(ValueError, reason):
                engine.probe(sys.executable)
        self.assertIn("dependency", engine._failure(1, "dyld: Library not loaded: libiperf"))

    def test_decimal_udp_per_stream_and_reverse(self):
        args = client(protocol="UDP", streams=4, rate_mbps=20, direction="download")
        self.assertEqual(args[args.index("-b") + 1], "5000000")
        self.assertEqual(args[args.index("-P") + 1], "4")
        self.assertTrue({"-R", "-u", "--json-stream", "--forceflush"} <= set(args))
        self.assertFalse({"-b", "-u", "-R", "-P", "-J"} & set(client()))
        self.assertNotIn("-B", client(source=""))
        self.assertIn("-6", client(target="fe80::2%en1", source="fe80::1%en1"))

    def test_bad_and_unbounded_arguments(self):
        for invalid in (0, -1, float("inf"), float("nan"), True, "2", 1001):
            with self.assertRaises(ValueError):
                client(protocol="UDP", rate_mbps=invalid)
        for change in (dict(port=0), dict(port=65536), dict(port=52.01), dict(seconds=61),
                       dict(streams=9), dict(streams=0), dict(interval=0), dict(interval=61),
                       dict(source="::1"), dict(target="--help"), dict(target="192.0.2.2:90"),
                       dict(protocol="udp"), dict(direction="both")):
            with self.assertRaises(ValueError):
                client(**change)

    def test_server_requires_specific_bind(self):
        for source in ("", "0.0.0.0", "::", "::ffff:0.0.0.0", "ff02::1", "255.255.255.255",
                       "fe80::1", "::1%en0", "-D", None):
            with self.assertRaises(ValueError):
                engine.server_args(STANDARD, source, 5201, False)
        args = engine.server_args(STANDARD, "2001:db8::3", 5201, False)
        self.assertIn("-6", args)
        self.assertNotIn("-1", args)
        self.assertEqual(args[args.index("-B") + 1], "2001:db8::3")
        self.assertIn("-1", engine.server_args(STANDARD, "192.0.2.1", 5201, True))

    def test_verified_server_lines(self):
        self.assertEqual(engine.server_event("Server listening on 5201 (test #1)"), ("ready", ""))
        self.assertEqual(engine.server_event("Server listening on 5201 (test #10)"), ("idle", ""))
        self.assertEqual(engine.server_event("Accepted connection from 2001:db8::4, port 58021"),
                         ("busy", "2001:db8::4"))
        self.assertEqual(engine.server_event("[  5]   1.00 sec 1 Mbit/sec"), ("", ""))


def script(source):
    return [sys.executable, "-u", "-c", source]


class ProcessTests(unittest.TestCase):
    def test_fragmented_stdout_separate_stderr_and_final_line(self):
        lines = []
        result = engine.run(script(
            "import os, time; os.write(1, b'{'); os.write(2, b'info'); time.sleep(0.05); "
            "os.write(1, b'}\\r\\nlast')"), threading.Event(), 3, lines.append)
        self.assertEqual(result, engine.Outcome("completed", "", "{}\r\nlast", "info"))
        self.assertEqual(lines, ["{}", "last"])

    def test_bounded_pipes(self):
        for fd, limit in ((2, 65536), (1, 4 * 1024 * 1024)):
            result = engine.run(script(f"import os; os.write({fd}, b'x'*{limit + 1})"),
                                threading.Event(), 3, None)
            self.assertEqual(result.status, "failed")
            self.assertLessEqual(len(result.stderr if fd == 2 else result.stdout), limit)

    def test_no_launch_after_stop(self):
        stop = threading.Event()
        stop.set()
        with patch.object(subprocess, "Popen") as spawn:
            result = engine.run(script("raise Exception"), stop, 2, None)
        self.assertEqual(result.status, "cancelled")
        spawn.assert_not_called()

    def test_stop_owns_only_its_process_tree(self):
        stop = threading.Event()
        pids = []

        def stop_after_child(line):
            pids.extend(map(int, line.split()))
            stop.set()

        with subprocess.Popen(script("import time; time.sleep(10)")) as other:
            try:
                result = engine.run(script(
                    "import os, subprocess, sys, time; "
                    "child=subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(8)']); "
                    "print(os.getpid(), child.pid); time.sleep(8)"),
                    stop, 3, stop_after_child)
                self.assertEqual(result.status, "cancelled")
                self.assertIsNone(other.poll())
                self.assertEqual(len(pids), 2)
                for pid in pids:
                    try:
                        process = psutil.Process(pid)
                        process.wait(1)
                    except psutil.NoSuchProcess:
                        pass
                    self.assertFalse(psutil.pid_exists(pid))
            finally:
                other.terminate()

    def test_expiry_while_busy_after_sleep(self):
        resumed = threading.Event()
        events = []

        def progress(state, peer):
            events.append((state, peer))
            resumed.set()

        clock = time.time
        with patch.object(engine.time, "time", side_effect=lambda: clock() + 301 * resumed.is_set()):
            args = script("import time; print('Accepted connection from 192.0.2.1, port 2222'); "
                          "time.sleep(2)") + ["-p", "5201", "-B", "192.0.2.2"]
            result = engine.run(args, threading.Event(), 300, None, server=True, on_server=progress)
        self.assertEqual(events, [("busy", "192.0.2.1")])
        self.assertEqual(result.status, "expired")

    def test_monotonic_deadline_cannot_be_extended_by_clock_change(self):
        with patch.object(engine.time, "monotonic", side_effect=[1, 301]), patch.object(
                engine.time, "time", side_effect=[1000, 500]):
            deadline = engine._Deadline(300)
            self.assertGreaterEqual(deadline.elapsed(), deadline.seconds)

    def test_readiness_timeout_fails_closed(self):
        with patch.object(engine._Deadline, "elapsed", return_value=6), patch.object(
                engine, "_socket_state", return_value=("", "")):
            args = script("import time; time.sleep(2)") + ["-p", "5201", "-B", "192.0.2.2"]
            result = engine.run(args, threading.Event(), 300, None, server=True)
        self.assertEqual(result.status, "failed")
        self.assertIn("readiness", result.message)


LOCAL = "127.0.0.1"


@unittest.skipUnless(os.environ.get("PINT_TEST_IPERF3"), "Opt in with a trusted PINT_TEST_IPERF3 path")
class StockLoopbackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = engine.probe(os.environ["PINT_TEST_IPERF3"])

    @contextmanager
    def listen(self, timeout=8, one_off=False):
        with socket.socket() as temporary:
            temporary.bind((LOCAL, 0))
            self.port = temporary.getsockname()[1]
        self.events = []
        self.idle = threading.Event()
        ready = threading.Event()
        stop = threading.Event()

        def report(state, peer):
            self.events.append((state, peer))
            if state == "ready":
                ready.set()
            elif state == "idle":
                self.idle.set()

        args = engine.server_args(self.engine, LOCAL, self.port, one_off)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(engine.run, args, stop, timeout, None, server=True, on_server=report)
            try:
                self.assertTrue(ready.wait(2), "No verified listening state")
                yield future
            finally:
                stop.set()
                self.outcome = future.result(timeout=3)
        self.assert_closed()

    def assert_closed(self):
        with socket.socket() as check:
            if os.name != "nt":
                check.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            check.bind((LOCAL, self.port))
            check.listen(1)

    def stock(self, *extra, seconds=1):
        # Keep even TCP tests capped on loopback during development.
        return subprocess.run([self.engine.path, "-c", LOCAL, "-B", LOCAL, "-p", str(self.port),
                               "-t", str(seconds), "-b", "1000000", "-J", *extra],
                              capture_output=True, timeout=seconds + 3, text=True)

    def test_stock_clients_forward_reverse_and_udp(self):
        with self.listen():
            for index, extra in enumerate(((), ("-R",), ("-u",))):
                # iPerf3 closes and reopens its listener between independent clients.
                # Wait for the next listening state without probing or retrying.
                if index:
                    self.assertTrue(self.idle.wait(2), f"Server did not return to idle before {extra}")
                self.idle.clear()
                result = self.stock(*extra)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("end", json.loads(result.stdout))
        self.assertEqual(self.outcome.status, "cancelled")
        self.assertIn(("busy", LOCAL), self.events)
        self.assertIn(("idle", ""), self.events)

    def test_one_off_listener_consumed_only_by_client(self):
        with self.listen(one_off=True) as future:
            self.assertEqual(self.stock().returncode, 0)
            self.assertEqual(future.result(timeout=2).status, "completed")
        self.assertNotEqual(self.stock("-R").returncode, 0)

    def test_expiry_without_client(self):
        with self.listen(timeout=1.5) as future:
            self.assertEqual(future.result(timeout=3).status, "expired")

    def test_expiry_interrupts_stock_client(self):
        with self.listen(timeout=1.5) as future:
            client = self.stock(seconds=3)
            self.assertEqual(future.result(timeout=3).status, "expired")
        self.assertIn(("busy", LOCAL), self.events)
        self.assertTrue(client.returncode or "error" in json.loads(client.stdout))

    def test_port_conflict_preserves_existing_listener(self):
        with socket.socket() as existing:
            existing.bind((LOCAL, 0))
            self.port = existing.getsockname()[1]
            existing.listen(1)
            result = engine.run(engine.server_args(self.engine, LOCAL, self.port, False),
                                threading.Event(), 2, None, server=True)
            self.assertEqual(result.status, "failed")
            self.assertIn("Port in use", result.message)
            self.assertEqual(existing.getsockname(), (LOCAL, self.port))
            existing.setblocking(False)
            with self.assertRaises(BlockingIOError):
                existing.accept()
        self.assert_closed()
