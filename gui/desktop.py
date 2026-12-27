"""Launch management connections using the host's desktop tools."""

import ipaddress
import ntpath
import os
import platform
import plistlib
import re
import shutil
import subprocess
import sys
from enum import Enum, auto
from xml.parsers.expat import ExpatError

from gui import native


def management_address(value):
    """Accept only IP literals received from discovery packets."""
    if not isinstance(value, str):
        raise ValueError("Expected an IP address")
    address = ipaddress.ip_address(value)
    scope = getattr(address, "scope_id", None)
    # Match PiNT Terminal’s ConnectRequest before reporting a successful launch.
    if scope and not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", scope):
        raise ValueError("Invalid address scope")
    return str(address)


def leave_start_folder():
    """Move out of the folder that PiNT was opened from, which is often Downloads. For Windows.

    Scapy looks for helper programs in the current folder first. As it loads it runs any
    windump.exe there, and it starts the Npcap service with whatever "sc" it finds.
    """
    for folder in (os.path.expanduser("~"), os.environ.get("SystemRoot") or r"C:\Windows"):
        try:
            os.chdir(folder)
            return
        except OSError:
            pass


def _on_path(program):
    """Search PATH only. shutil.which() tries the current folder first on Windows."""
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        candidate = os.path.join(folder.strip('"'), program)
        if os.path.isabs(candidate) and os.path.isfile(candidate):
            return candidate
    return None


def _find_putty():
    found = _on_path("putty.exe")
    if found:
        return found
    for candidate in (
        r"C:\Program Files\PuTTY\putty.exe",
        r"C:\Program Files (x86)\PuTTY\putty.exe",
        os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Programs\PuTTY\putty.exe"),
        os.path.join(os.environ.get("APPDATA", ""), r"PuTTY\putty.exe"),
    ):
        if ntpath.isabs(candidate) and os.path.isfile(candidate):
            return candidate
    return None


DOWNLOADS = "https://pinetworktools.com/terminal#downloads"


class Launch(Enum):
    PREFILLED = auto()
    COPY_ADDRESS = auto()
    DOWNLOAD = auto()
    BROWSER_FAILED = auto()
    SYSTEM = auto()


def system_client():
    return "macOS Terminal" if sys.platform == "darwin" else "Windows clients"


def supports_terminal():
    if sys.platform == "win32":
        return platform.machine().lower() in ("amd64", "x86_64", "arm64")
    if sys.platform != "darwin":
        return False
    version = platform.mac_ver()[0].split(".")
    if len(version) < 2 or not all(part.isdecimal() for part in version[:2]):
        return False
    if tuple(map(int, version[:2])) < (15, 4):
        return False
    if platform.machine() == "arm64":
        return True
    return _translated_mac()


def _translated_mac():
    # An Intel build of Desktop can also be running on Apple Silicon under Rosetta.
    import ctypes
    translated = ctypes.c_int()
    size = ctypes.c_size_t(ctypes.sizeof(translated))
    return (ctypes.CDLL(None).sysctlbyname(b"sysctl.proc_translated", ctypes.byref(translated),
                                            ctypes.byref(size), None, 0) == 0 and translated.value == 1)


def _mac_terminal():
    app = native.mac_application("com.pinetworktools.terminal")
    if not app or not app.is_absolute() or not app.is_dir():
        return None
    try:
        with (app / "Contents" / "Info.plist").open("rb") as source:
            version = plistlib.load(source).get("CFBundleShortVersionString")
    except (OSError, ValueError, AttributeError, ExpatError, plistlib.InvalidFileException):
        version = None
    return str(app), version


def _can_connect(version):
    # An unknown or pre-release version might quit immediately on --connect.
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]{1,9}(\.[0-9]{1,9}){2}", version):
        return False
    return tuple(map(int, version.split("."))) >= (0, 7, 6)


def _external_env():
    """Strip only this frozen app's library paths from a child's environment."""
    env = os.environ.copy()
    bundle = getattr(sys, "_MEIPASS", None)
    if bundle:
        env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
        path = ntpath if sys.platform == "win32" else os.path
        prefix = path.normcase(path.normpath(bundle))
        for key in ("PATH", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH"):
            if key not in env:
                continue
            outside = []
            for entry in env[key].split(path.pathsep):
                name = path.normcase(path.normpath(entry.strip('"')))
                if name != prefix and not name.startswith(prefix + path.sep):
                    outside.append(entry)
            if outside:
                env[key] = path.pathsep.join(outside)
            else:
                del env[key]
    return env


def _open_mac(*args):
    subprocess.run(["/usr/bin/open", *args], check=True, capture_output=True,
                   timeout=5, env=_external_env())


def _open_downloads():
    try:
        if sys.platform == "darwin":
            _open_mac(DOWNLOADS)
        else:
            os.startfile(DOWNLOADS)
    except (OSError, subprocess.SubprocessError):
        return Launch.BROWSER_FAILED
    return Launch.DOWNLOAD


def launch_terminal(protocol, host, *, use_pint=True):
    host = management_address(host)
    if protocol not in ("ssh", "telnet"):
        raise ValueError("Unsupported connection type")
    if use_pint and supports_terminal():
        if sys.platform == "darwin":
            found = _mac_terminal()
        else:
            from gui.windows_terminal import registered_terminal
            found = registered_terminal()
        if not found:
            return _open_downloads()
        app, version = found
        args = ["--connect", protocol, host] if _can_connect(version) else []
        if sys.platform == "darwin":
            _open_mac("-n", "-a", app, *(["--args", *args] if args else []))
        else:
            from gui.windows_terminal import start
            start([app, *args], _external_env())
        return Launch.PREFILLED if args else Launch.COPY_ADDRESS

    if sys.platform == "darwin":
        if protocol == "telnet" and not shutil.which("telnet"):
            raise RuntimeError("Telnet is not installed. Use SSH or install a Telnet client.")
        url_host = f"[{host}]" if ":" in host else host
        _open_mac("-a", "Terminal", f"{protocol}://{url_host}")
    elif sys.platform == "win32":
        from gui.windows_terminal import start
        putty = _find_putty()
        if putty:
            start([putty, f"-{protocol}", host], _external_env())
        else:
            program = _on_path(f"{protocol}.exe")
            if not program:
                raise RuntimeError(f"Install PuTTY or enable the Windows {protocol.upper()} client.")
            start([program, host], _external_env(), console=True)
    else:
        raise RuntimeError(f"Open a terminal and run: {protocol} {host}")
    return Launch.SYSTEM
