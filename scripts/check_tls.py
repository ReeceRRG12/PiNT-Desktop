"""Verify both OpenSSL copies inside a finished app. Never contact a server."""

from datetime import date, datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

# Approved LTS branch, minimum patch and upstream end of support.
# Review these together with the release Python and build_cryptography.py.
# https://openssl-library.org/source/
MINIMUM = (3, 5, 10)
END_OF_SUPPORT = date(2030, 4, 8)


def validate(report, today):
    if today >= END_OF_SUPPORT:
        raise ValueError("OpenSSL 3.5 support has ended. Review the release toolchain.")
    for name in ("ssl", "backend"):
        version = report.get(name, "")
        match = re.fullmatch(r"OpenSSL (\d+)\.(\d+)\.(\d+)(?: +\d{1,2} [A-Za-z]{3} \d{4})?", version)
        if not match:
            raise ValueError(f"Unrecognised {name} version: {version!r}")
        parts = tuple(map(int, match.groups()))
        if parts[:2] != MINIMUM[:2] or parts < MINIMUM:
            raise ValueError(f"Unapproved {name} version: {version}")
    for name, expected in (("legacy", False), ("certificates", True), ("flow", True), ("av", True)):
        if report.get(name) is not expected:
            raise ValueError(f"Packaged check failed: {name}")


def check(program):
    env = dict(os.environ, PINT_FLOW_OFFLINE="1")
    env.pop("CRYPTOGRAPHY_OPENSSL_NO_LEGACY", None)
    with TemporaryDirectory() as folder:
        subprocess.run([program.resolve(), "--check-tls"], cwd=folder, env=env, check=True, timeout=60)
        report = json.loads((Path(folder) / "pint-tls.json").read_text(encoding="utf-8"))
    print("Packaged TLS:", report, flush=True)
    validate(report, datetime.now(timezone.utc).date())


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Pass the path to the packaged PiNT executable.")
    check(Path(sys.argv[1]))
