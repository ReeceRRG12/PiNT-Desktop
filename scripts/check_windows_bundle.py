"""Launch the Windows package on a disposable runner and check its private runtime."""

import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import time

import psutil

ROOT = Path(__file__).resolve().parents[1]


def startup_window(pid):
    """An owned Npcap prompt can appear before the main window."""
    user = ctypes.windll.user32
    found = []

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def visit(handle, _):
        hwnd = wintypes.HWND(handle)
        owner = wintypes.DWORD()
        user.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value == pid and user.IsWindowVisible(hwnd):
            title = ctypes.create_unicode_buffer(256)
            user.GetWindowTextW(hwnd, title, len(title))
            if title.value in ("Packet capture setup", "Select Network Interface") or title.value.startswith("PiNT "):
                found.append(title.value)
        return True

    user.EnumWindows(visit, 0)
    return next(iter(found), "")


def check(directory):
    # No build tools on PATH and no pre-existing PyInstaller extraction directory.
    windows = Path(os.environ["SystemRoot"])
    env = dict(os.environ, TMP=str(directory), TEMP=str(directory),
               PATH=os.pathsep.join(map(str, (windows / "System32", windows))))
    launcher = subprocess.Popen([ROOT / "dist/pint.exe"], cwd=directory, env=env)
    parent = psutil.Process(launcher.pid)
    try:
        deadline = time.monotonic() + 40
        while launcher.poll() is None and time.monotonic() < deadline:
            children = parent.children()
            if children and (title := startup_window(children[0].pid)):
                print("Reached", title)
                break
            time.sleep(0.25)
        else:
            raise RuntimeError(f"PiNT did not reach startup (exit code {launcher.poll()})")

        engine, = directory.glob("_MEI*/engine")
        for name in ("iperf3.exe", "cygwin1.dll", "IPERF3-LICENSE.txt"):
            if (engine / name).read_bytes() != (ROOT / "build/engine" / name).read_bytes():
                raise RuntimeError(f"Packaged {name} differs from the tested build")
        binary = engine / "iperf3.exe"
        subprocess.run([binary, "--version"], cwd=directory, env=env, check=True, timeout=10)
        print("Verified the extracted engine, DLL and licence without the build toolchain.")
    finally:
        # Only the GUI child belongs to the smoke test. Allow the bootloader to clean up.
        if launcher.poll() is None:
            for child in parent.children():
                child.terminate()
            try:
                launcher.wait(timeout=10)
            except subprocess.TimeoutExpired:
                launcher.kill()
                launcher.wait()


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        check(Path(tmp))
