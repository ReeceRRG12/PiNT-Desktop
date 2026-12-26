"""Session-only TLS. The peer must still be approved before any test actions."""

import errno
import hashlib
import json
import math
import re
import secrets
import select
import socket
import ssl
import threading
from time import monotonic

from flow.network import validate_bind
from .safety import require_live

_MAX = 16 << 10


def _object(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError
        obj[k] = v
    return obj


def _finite(text):
    n = float(text)
    if not math.isfinite(n):
        raise ValueError
    return n


class Channel:
    def __init__(self, sock: ssl.SSLSocket):
        self.address = sock.getpeername()[0]
        self._sock = sock
        self._buf = bytearray()
        self._write = threading.Lock()
        self._io = threading.Lock()
        self._read = threading.Lock()

    def _transfer(self, deadline, send=None):
        while True:
            if monotonic() >= deadline:
                raise TimeoutError("Control channel timed out")
            try:
                with self._io:
                    return self._sock.recv(65536) if send is None else self._sock.send(send)
            except ssl.SSLWantReadError:
                read = True
            except ssl.SSLWantWriteError:
                read = False
            except OSError:
                raise ConnectionError("Control channel closed") from None
            try:
                select.select(
                    [self._sock] if read else [],
                    [] if read else [self._sock],
                    [],
                    max(0, deadline - monotonic()),
                )
            except (ValueError, OSError):
                raise ConnectionError("Control channel closed") from None

    def send(self, message: dict, *, timeout=15):
        if not isinstance(message, dict):
            raise ValueError("Expected an object")
        try:
            data = json.dumps(
                message, allow_nan=False, ensure_ascii=False, separators=(",", ":")
            ).encode()
        except (TypeError, ValueError, RecursionError):
            raise ValueError("Invalid control message") from None
        if len(data) > _MAX:
            raise ValueError("Control message too large")
        with self._write:
            deadline = monotonic() + timeout
            view = memoryview(len(data).to_bytes(4, "big") + data)
            try:
                while view:
                    size = self._transfer(deadline, view)
                    if not size:
                        raise ConnectionError("Control channel closed")
                    view = view[size:]
            except OSError:
                self.close()
                raise

    def receive(self, timeout=15, *, limit=_MAX) -> dict:
        deadline = monotonic() + timeout
        with self._read:
            try:
                while True:
                    if self._sock.fileno() < 0:
                        raise ConnectionError("Control channel closed")
                    if len(self._buf) >= 4:
                        size = int.from_bytes(self._buf[:4], "big")
                        if size > min(limit, _MAX):
                            raise ValueError
                        if len(self._buf) >= 4 + size:
                            raw = self._buf[4 : 4 + size]
                            del self._buf[: 4 + size]
                            obj = json.loads(
                                raw.decode(),
                                object_pairs_hook=_object,
                                parse_float=_finite,
                                parse_constant=_finite,
                            )
                            if not isinstance(obj, dict):
                                raise ValueError
                            return obj
                    chunk = self._transfer(deadline)
                    if not chunk:
                        raise ConnectionError("Control channel closed")
                    self._buf.extend(chunk)
            except (ValueError, RecursionError):
                self.close()
                raise ConnectionError("Invalid control frame") from None

    def close(self):
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._sock.close()


def _check_pairing(cancel, deadline):
    if cancel.is_set():
        raise ValueError("Pairing cancelled.")
    if monotonic() >= deadline:
        raise TimeoutError("Pairing timed out.")


def _wait_socket(sock, writing, cancel, deadline):
    while True:
        _check_pairing(cancel, deadline)
        read, write, errors = select.select(
            [] if writing else [sock], [sock] if writing else [], [sock], 0.025
        )
        if read or write or errors:
            return


def _bound_connect(sock, source, address, cancel, deadline):
    """One non-blocking IPv4 attempt, cancellable even before TLS starts."""
    _check_pairing(cancel, deadline)
    sock.setblocking(False)
    sock.bind((validate_bind(source), 0))
    code = sock.connect_ex(address)
    if code in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY):
        _wait_socket(sock, True, cancel, deadline)
        code = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    if code:
        raise OSError(code, "Connection failed")
    if sock.getsockname()[0] != source:
        raise ValueError("The control connection left the approved address.")


def _handshake(sock, cancel, deadline):
    while True:
        _check_pairing(cancel, deadline)
        try:
            sock.do_handshake()
            return
        except ssl.SSLWantReadError:
            _wait_socket(sock, False, cancel, deadline)
        except ssl.SSLWantWriteError:
            _wait_socket(sock, True, cancel, deadline)


def join(host: str, port: int, invite: str, *, source: str, cancel) -> Channel:
    require_live()
    target = validate_bind(host)
    validate_bind(source)
    if not isinstance(invite, str) or not re.fullmatch(
        r"[a-f0-9]{64}\.[A-Za-z0-9_-]{43}", invite
    ):
        raise ValueError(
            "This isn't a complete invitation. Copy the whole line from the AV peer."
        )
    pin, token = invite.split(".")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    # Offline endpoint identity comes exclusively from the trusted invitation.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    place = f"{target} on port {port}"
    try:
        deadline = monotonic() + 5
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            _bound_connect(sock, source, (target, port), cancel, deadline)
        except BaseException:
            sock.close()
            raise
    except TimeoutError:
        raise ConnectionError(
            f"No answer from {place}. Check the AV peer's address and firewall."
        ) from None
    except ConnectionRefusedError:
        raise ConnectionError(
            f"Nothing is listening at {place}. Check that the session is open in the AV peer."
        ) from None
    except OSError as exc:
        raise ConnectionError(f"Cannot reach {place}. {exc.strerror or exc}") from None
    reason = (
        "The secure connection failed. Check that the peer supports AV v1."
    )
    try:
        sock = context.wrap_socket(sock, do_handshake_on_connect=False)
        _handshake(sock, cancel, deadline)
        digest = hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest()
        if not secrets.compare_digest(pin, digest):
            reason = (
                f"This invitation isn't from the session at {place}. "
                "Check the address, or ask for a new invitation."
            )
            raise ValueError
        reason = (
            "The AV peer refused this invitation. Each one works once, for two minutes. "
            "Ask for a new one."
        )
        sock.setblocking(False)
        channel = Channel(sock)
        _check_pairing(cancel, deadline)
        channel.send({"ticket": token}, timeout=0.25)
        while True:
            _check_pairing(cancel, deadline)
            try:
                reply = channel.receive(0.025, limit=256)
                break
            except TimeoutError:
                continue
        if reply != {"paired": True}:
            raise ValueError
        return channel
    except (OSError, ValueError):
        sock.close()
        if cancel.is_set():
            raise ValueError("Pairing cancelled.") from None
        raise ValueError(reason) from None
