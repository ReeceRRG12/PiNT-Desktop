"""A trusted local iPerf3, always launched in the foreground by a worker.

Packaged builds use their private engine. Source builds check known local
installations. Never search the working directory, PATH, imports or peer input.
"""
from dataclasses import dataclass
import ipaddress
import math
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time

OFFLINE_NOTICE = "Flow is offline. Live tests, servers and iPerf3 checks are disabled."


def offline() -> bool:
    """One hold for every part of Flow, including stock iPerf3, AV tests and loopback."""
    # Windows can keep a trailing space or quotes. Only a clear "no" leaves Flow live.
    value = os.environ.get("PINT_FLOW_OFFLINE", "").strip().casefold()
    if value not in ("", "0", "false", "no", "off"):
        return True
    # A local hold stays in the source checkout. It never travels inside a package.
    if getattr(sys, "frozen", False):
        return False
    return (Path(__file__).resolve().parents[1] / ".local" / "offline-only").is_file()


def require_live():
    if offline():
        raise ValueError(OFFLINE_NOTICE)


@dataclass(frozen=True)
class Engine:
    path: str
    version: str
    stream: bool = False
    options: frozenset = frozenset()


@dataclass(frozen=True)
class Outcome:
    status: str
    message: str = ""
    stdout: str = ""
    stderr: str = ""


def _executable(path):
    if not path or not os.path.isabs(path) or path.startswith(("//", "\\\\")):
        return False
    if os.name == "nt" and not path.lower().endswith(".exe"):
        return False
    return os.path.isfile(path) and os.access(path, os.X_OK)


def bundled_path():
    """Return the expected helper even if the installation needs repair."""
    if not getattr(sys, "frozen", False):
        return ""
    return str(Path(sys._MEIPASS) / "engine" / ("iperf3.exe" if sys.platform == "win32" else "iperf3"))


def discover():
    if bundled := bundled_path():
        return bundled
    if os.name == "nt":
        candidates = (
            str(Path(root) / folder / "iperf3.exe")
            for root in (os.getenv("ProgramFiles"), os.getenv("ProgramFiles(x86)"))
            if root for folder in ("iperf3", "iperf")
        )
    else:
        candidates = ("/opt/homebrew/bin/iperf3", "/usr/local/bin/iperf3",
                      "/opt/local/bin/iperf3", "/usr/bin/iperf3")
    return next((path for path in candidates if _executable(path)), "")


def probe(path, stop=None):
    """Check the operator's trusted binary. Version text is not a signature."""
    require_live()
    path = str(path or "")
    if path and path == bundled_path():
        root = Path(sys._MEIPASS).resolve()
        if not _executable(path) or not Path(path).resolve().is_relative_to(root):
            raise ValueError("Bundled iPerf3 unavailable. Reinstall PiNT or choose a trusted copy.")
    if not _executable(path):
        raise ValueError("Choose a trusted, executable local iPerf3 file.")
    if stop is None:
        stop = threading.Event()

    def query(flag):
        result = run([path, flag], stop, 3, None)
        if result.status != "completed":
            raise ValueError(result.message or "Cannot check iPerf3 dependencies.")
        return result.stdout + "\n" + result.stderr

    version = re.search(r"^iperf3?\s+(?:version\s+)?(\d+\.\d+(?:\.\d+)?)\b",
                        query("--version"), re.IGNORECASE | re.MULTILINE)
    if version and version[1].startswith("2."):
        raise ValueError("This is iPerf2. Choose iPerf3 instead.")
    if not version or not version[1].startswith("3."):
        raise ValueError("Cannot identify a compatible iPerf3 version.")
    options = frozenset(re.findall(r"(?<!\S)(--[\w-]+|-[a-zA-Z0-9])(?=[,=\s]|$)",
                                   query("--help")))
    stream = "--json-stream" in options
    if not {"-c", "-s", "-p", "-t"} <= options or not (stream or "-J" in options):
        raise ValueError("Incompatible build. Choose iPerf3 with JSON support.")
    return Engine(path, version[1], stream, options)


def _number(value, minimum, maximum, name, integer=False):
    if (type(value) not in (int, float) or not minimum <= value <= maximum
            or (integer and value != int(value))):
        raise ValueError(f"{name} must be between {minimum} and {maximum}.")
    return int(value) if integer else value


def _address(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-fA-F0-9:.]+(?:%[\w.-]{1,63})?", value):
        raise ValueError("Use a resolved IP address with a valid optional IPv6 zone.")
    address = ipaddress.ip_address(value)
    unicast = getattr(address, "ipv4_mapped", None) or address
    if unicast.is_unspecified or unicast.is_multicast or str(unicast) == "255.255.255.255":
        raise ValueError("Use a specific unicast address.")
    # iPerf3 treats %device on a non-link-local address as --bind-dev.
    if address.version == 6 and address.is_link_local != bool(address.scope_id):
        raise ValueError("Use a scope only for a link-local IPv6 address, such as fe80::1%en0.")
    return address


def _arguments(engine, address, port, source):
    address = _address(address)
    port = _number(port, 1, 65535, "Port", True)
    args = ["-p", str(port)]
    family = f"-{address.version}"
    if family in engine.options:
        args.append(family)
    if source != "":
        if _address(source).version != address.version:
            raise ValueError("Local and remote addresses must use the same IP family.")
        args.extend(["-B", source])
    if "--forceflush" in engine.options:
        args.append("--forceflush")
    return args


def _checked(engine, args):
    for arg in args:
        if arg.startswith("-") and arg not in engine.options:
            raise ValueError(f"iPerf3 {engine.version} does not support {arg}. "
                             "Change the selection or choose a compatible build.")
    return [engine.path, *args]


def client_args(engine, target, port, source, direction, protocol, seconds, streams,
                rate_mbps, interval, *, device=""):
    seconds = _number(seconds, 1, 60, "Duration (seconds)", True)
    streams = _number(streams, 1, 8, "Streams", True)
    interval = _number(interval, 0.1, 60, "Interval (seconds)")
    if direction not in ("upload", "download") or protocol not in ("TCP", "UDP"):
        raise ValueError("Choose upload or download and TCP or UDP.")
    args = ["-c", target, *_arguments(engine, target, port, source),
            "-t", str(seconds), "--json-stream" if engine.stream else "-J"]
    if device:
        # A native device is supplied only by the reviewed local adapter.
        if not source or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", device):
            raise ValueError("Choose a valid adapter and source address.")
        args.extend(["--bind-dev", device])
    if interval != 1 or "-i" in engine.options:
        args.extend(["-i", str(interval)])
    if streams > 1:
        args.extend(["-P", str(streams)])
    if direction == "download":
        args.append("-R")
    if protocol == "UDP":
        rate = _number(rate_mbps, 0.01, 1000, "Total UDP rate (Mbps)")
        # iPerf3 applies -b to each stream. Never exceed the chosen total.
        args.extend(["-u", "-b", str(math.floor(rate * 1_000_000 / streams))])
    return _checked(engine, args)


def server_args(engine, source, port, one_off):
    args = ["-s", *_arguments(engine, source, port, source)]
    if one_off:
        args.append("-1")
    return _checked(engine, args)


def server_event(line):
    """Report only recognisable local server messages, never remote summaries."""
    listening = re.match(r"^Server listening on \d+\b(?: \(test #(\d+)\))?", line)
    if listening:
        return ("ready" if listening[1] in (None, "1") else "idle", "")
    accepted = re.match(r"^Accepted connection from ([^,\s]+),? port \d+\b", line)
    if accepted:
        try:
            return "busy", str(ipaddress.ip_address(accepted[1]))
        except ValueError:
            return "busy", ""
    return "", ""


def _socket_state(pid, address, port):
    """Fallback for block-buffered server output. Never connect to a listener."""
    try:
        import psutil
    except ImportError:
        return "", ""
    try:
        process = psutil.Process(pid)
        connections = getattr(process, "net_connections", None) or process.connections
        listening = False
        for sock in connections(kind="tcp"):
            if not sock.laddr or sock.laddr.port != port:
                continue
            if ipaddress.ip_address(sock.laddr.ip.split("%")[0]) != address:
                continue
            if sock.status == psutil.CONN_ESTABLISHED and sock.raddr:
                return "busy", sock.raddr.ip
            if sock.status == psutil.CONN_LISTEN:
                listening = True
        return ("ready", "") if listening else ("", "")
    except (psutil.Error, OSError, NotImplementedError, ValueError):
        return "", ""


class _ServerWatch:
    def __init__(self, args, callback):
        self.address = ipaddress.ip_address(args[args.index("-B") + 1].split("%")[0])
        self.port = int(args[args.index("-p") + 1])
        self.callback = callback
        self.next_check = 0.5
        self.last = ("", "")
        self.lock = threading.Lock()

    def report(self, state, peer):
        if not state:
            return
        with self.lock:
            if state == "ready" and self.last[0]:
                state = "idle" if self.last[0] != "ready" else "ready"
            if (state, peer) != self.last:
                self.last = state, peer
                if self.callback:
                    self.callback(state, peer)

    def check(self, pid, elapsed):
        if elapsed >= self.next_check:
            self.next_check = elapsed + 0.5
            self.report(*_socket_state(pid, self.address, self.port))
        return bool(self.last[0]) or elapsed < 5


class _Deadline:
    def __init__(self, seconds):
        self.seconds = seconds
        self.start = time.monotonic()
        self.wall = time.time()

    def elapsed(self):
        # monotonic may pause during sleep. A forward clock adjustment can
        # shorten the exposure, a backward adjustment can never extend it.
        return max(time.monotonic() - self.start, time.time() - self.wall)


def _windows_job(process):
    """Keep all descendants in a private Windows job, including after parent exit."""
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.restype = wintypes.HANDLE
    kernel.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    kernel.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    job = kernel.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    if not kernel.AssignProcessToJobObject(job, int(process._handle)):
        error = ctypes.get_last_error()
        kernel.CloseHandle(job)
        if process.poll() is None:
            raise ctypes.WinError(error)
        return None  # Short-lived --version process already finished.

    def close():
        try:
            kernel.TerminateJobObject(job, 1)
        finally:
            kernel.CloseHandle(job)
    return close


def _shutdown(process, close_job):
    if process.poll() is None:
        try:
            if os.name == "nt":
                process.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                os.killpg(process.pid, signal.SIGINT)
        except (OSError, SystemError):
            pass  # Windowed builds have no console for CTRL_BREAK. Python 3.11 makes that a SystemError.
        try:
            process.wait(timeout=0.4)
        except subprocess.TimeoutExpired:
            pass
    if close_job:
        close_job()
    elif os.name != "nt":
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass  # macOS refuses a group that has only just exited. Anything still running is stopped below.
    if process.poll() is None:
        process.kill()
        process.wait(timeout=1)


def _read(pipe, sink, limit, failure, callback=None):
    """Separate pipes prevent a full stderr pipe blocking the JSON reader."""
    with pipe:
        try:
            while line := pipe.readline(limit + 1):
                if len(sink) + len(line) > limit:
                    failure.set()
                    break
                sink.extend(line)
                if callback:
                    callback(line.rstrip(b"\r\n").decode("utf-8", "replace"))
        except Exception:
            # A consumer exception must also stop the process, even when busy.
            failure.set()


def _failure(returncode, stderr, stdout=""):
    # JSON builds may send errors on stdout. Never surface arbitrary peer text.
    error = (stderr + stdout[-4096:]).lower()
    if "address already in use" in error or "only one usage" in error:
        return "Port in use. Choose another port."
    if "connection refused" in error:
        return "Connection refused. Check the server is still listening."
    if "server is busy" in error:
        return "Server busy. Wait for the other test to finish."
    if ("library not loaded" in error or "shared libraries" in error
            or returncode in (0xC0000135, 0xC000007B)):
        return "Missing or incompatible iPerf3 dependency. Check the local installation."
    return f"iPerf3 exited with code {returncode}. Check the endpoint and local installation."


def run(args, stop, timeout, on_line, *, server=False, on_server=None):
    """Run one bounded command synchronously on a worker, never a Tk thread.

    Line and server callbacks may run on reader threads. Both pipes are drained
    separately and joined before returning a terminal outcome.
    """
    if offline():
        return Outcome("failed", OFFLINE_NOTICE)
    deadline = _Deadline(_number(timeout, 0.01, 300, "Timeout (seconds)"))
    watch = _ServerWatch(args, on_server) if server else None
    if stop.is_set():
        return Outcome("cancelled", "Stopped before start.")
    kwargs = ({"creationflags": subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP}
              if os.name == "nt" else {"start_new_session": True})
    try:
        process = subprocess.Popen(args, shell=False, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)
    except OSError:
        return Outcome("failed", "Cannot launch iPerf3. Check the path, architecture and dependencies.")

    stdout, stderr = bytearray(), bytearray()
    failure = threading.Event()

    def output(line):
        if watch:
            watch.report(*server_event(line))
        if on_line:
            on_line(line)

    readers = []
    close_job = None
    status, message = "", ""
    try:
        if os.name == "nt":
            close_job = _windows_job(process)
        for reader_args in ((process.stdout, stdout, 4 * 1024 * 1024, failure, output),
                            (process.stderr, stderr, 64 * 1024, failure)):
            reader = threading.Thread(target=_read, args=reader_args, daemon=True)
            reader.start()
            readers.append(reader)
        while process.poll() is None:
            elapsed = deadline.elapsed()
            if stop.is_set():
                status, message = "cancelled", "Stopped."
            elif elapsed >= deadline.seconds:
                status, message = "expired", "Server expired." if server else "Test timed out."
            elif failure.is_set():
                break
            elif watch and not watch.check(process.pid, elapsed):
                status, message = "failed", "Cannot verify server readiness. Choose another iPerf3 build."
            if status:
                break
            stop.wait(0.05)
    except OSError:
        status, message = "failed", "Cannot isolate the iPerf3 process. Check system permissions."
    finally:
        _shutdown(process, close_job)
        for reader in readers:
            reader.join(timeout=1)
            if reader.is_alive():
                failure.set()
        if not readers:
            process.stdout.close()
            process.stderr.close()
    out = stdout.decode("utf-8", "replace")
    err = stderr.decode("utf-8", "replace")
    if not status:
        if failure.is_set():
            status, message = "failed", "Could not read iPerf3 output within safe limits."
        elif process.returncode:
            status, message = "failed", _failure(process.returncode, err, out)
        elif watch and not watch.last[0]:
            status, message = "failed", "Server exited before readiness could be verified."
        else:
            status = "completed"
    return Outcome(status, message, out, err)
