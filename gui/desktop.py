"""Launch management connections using the host's desktop tools."""

import ipaddress
import ntpath
import os
import re
import shutil
import subprocess
import sys


def management_address(value):
    """Accept only IP literals received from discovery packets."""
    address = ipaddress.ip_address(value)
    scope = getattr(address, "scope_id", None)
    if scope and not re.fullmatch(r"[A-Za-z0-9_.-]+", scope):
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


def launch_terminal(protocol, host):
    host = management_address(host)
    if protocol not in ("ssh", "telnet"):
        raise ValueError("Unsupported connection type")
    if sys.platform == "darwin":
        if protocol == "telnet" and not shutil.which("telnet"):
            raise RuntimeError("Telnet is not installed. Use SSH or install a Telnet client.")
        url_host = f"[{host}]" if ":" in host else host
        subprocess.run(["/usr/bin/open", "-a", "Terminal", f"{protocol}://{url_host}"],
                       check=True, capture_output=True, timeout=5)
    elif sys.platform == "win32":
        putty = _find_putty()
        if putty:
            subprocess.Popen([putty, f"-{protocol}", host])
            return
        program = _on_path(f"{protocol}.exe")
        if not program:
            raise RuntimeError(f"Install PuTTY or enable the Windows {protocol.upper()} client.")
        subprocess.Popen([program, host], creationflags=subprocess.CREATE_NEW_CONSOLE)
    else:
        raise RuntimeError(f"Open a terminal and run: {protocol} {host}")
