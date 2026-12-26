"""Only run reviewed in-memory Flow tests, never general discovery or GUI startup."""

import os
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SUITES = ("av_job", "av_report", "av_ui", "client", "source", "discovery", "offline",
          "ui", "native", "records", "session", "group")


def main():
    if len(sys.argv) != 1:
        raise SystemExit("This check takes no test selectors or destinations.")
    os.environ["PINT_FLOW_OFFLINE"] = "1"
    sys.dont_write_bytecode = True
    attempts = []

    def offline(event, args):
        if event.startswith("socket.") or event in {
            "subprocess.Popen", "os.system", "os.posix_spawn", "os.spawn",
            "os.fork", "os.forkpty", "os.exec", "os.startfile",
        }:
            attempts.append(event)
            raise RuntimeError("Offline check blocked " + event)

    sys.addaudithook(offline)
    sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
    # CustomTkinter probes the OS theme on import. Linux uses a gsettings
    # subprocess. Keep these headless controls independent of the host theme.
    with patch("darkdetect.theme", return_value="Light"):
        suite = unittest.defaultTestLoader.loadTestsFromNames(
            ["test_flow_" + name for name in SUITES])
        result = unittest.TextTestRunner().run(suite)
    if attempts:
        raise SystemExit("Blocked operations: " + ", ".join(sorted(set(attempts))))
    if [t for t in threading.enumerate() if t is not threading.main_thread()]:
        raise SystemExit("Unexpected worker after test completion.")
    if not result.wasSuccessful() or result.skipped or not result.testsRun:
        return 1
    print("Flow memory checks passed. No audited sockets, DNS or child processes. No workers left.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
