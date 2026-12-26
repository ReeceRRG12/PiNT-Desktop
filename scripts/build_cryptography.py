"""Build Flow's cryptography dependency against the same OpenSSL LTS as CPython.

Run with the release Python and Rust. Windows also needs the x64 MSVC developer
environment and native Perl. No system OpenSSL installation is changed.
"""

import os
from pathlib import Path
import platform
import subprocess
import sys
import tarfile
import tempfile

from build_iperf import archive

OPENSSL = "openssl-3.5.10"
SHA256 = "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
TARGETS = {
    ("darwin", "arm64"): "darwin64-arm64-cc",
    ("darwin", "x86_64"): "darwin64-x86_64-cc",
    ("win32", "amd64"): "VC-WIN64A",
}


def build():
    target = TARGETS.get((sys.platform, platform.machine().lower()))
    if target is None:
        raise SystemExit("Use the release runner for Windows x64, Apple Silicon or Intel Mac.")
    source = archive(f"https://github.com/openssl/openssl/releases/download/{OPENSSL}/{OPENSSL}.tar.gz", SHA256)
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        with tarfile.open(source) as files:
            files.extractall(root, filter="data")
        prefix = root / "static"
        flags = ["no-shared", "no-legacy", "no-tests", "no-makedepend", "--libdir=lib",
                 f"--prefix={prefix}", f"--openssldir={prefix / 'ssl'}"]
        if sys.platform == "win32":
            # The static certificate library needs no external assembler on Windows.
            flags.append("no-asm")
            make = ["nmake", "/s"]
        else:
            make = ["make", "-s", "-j4"]
        subprocess.run(["perl", "Configure", target, *flags], cwd=root / OPENSSL, check=True)
        subprocess.run([*make, "install_dev"], cwd=root / OPENSSL, check=True)
        # Never reuse an upstream wheel or a build linked to a runner's Homebrew libraries.
        env = dict(os.environ, OPENSSL_DIR=str(prefix), OPENSSL_STATIC="1",
                   CRYPTOGRAPHY_BUILD_OPENSSL_NO_LEGACY="1")
        subprocess.run([sys.executable, "-m", "pip", "install", "--no-cache-dir", "--force-reinstall",
                        "--no-binary=cryptography", "cryptography==50.0.2"], env=env, check=True)


if __name__ == "__main__":
    build()
