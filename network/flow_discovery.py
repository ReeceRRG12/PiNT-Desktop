"""On-demand DNS-SD browse. Never open a Flow server's single-use TCP connection."""

import asyncio
from dataclasses import dataclass, replace
from ipaddress import IPv4Address
import re
from threading import Event
from time import monotonic

from network import flow_engine, flow_source
from network.flow_path import Snapshot

SERVICE_TYPE = "_pint-flow._tcp.local."
_SUFFIX = "." + SERVICE_TYPE
_SECONDS = 4
_MAX_INSTANCES = 64
_KEYS = {b"txtvers", b"version", b"mode", b"wire", b"seconds", b"max_bps"}


@dataclass(frozen=True)
class Server:
    """Unverified suggestions only. Starting a test still requires normal path checks."""
    name: str
    host: str
    port: int
    mode: str = ""
    seconds: int = 0
    max_bps: int = 0


class _Instances:
    """Collect PTR names on the worker's event loop until the browser closes."""

    def __init__(self):
        self.names = {}

    def add_service(self, zc, service_type, name):
        if (service_type != SERVICE_TYPE or not name.lower().endswith(_SUFFIX)
                or len(self.names) >= _MAX_INSTANCES):
            return
        label = name[:-len(_SUFFIX)]
        if label.strip() and label.isprintable() and len(label.encode("utf-8")) <= 63:
            self.names[name.lower()] = name

    def update_service(self, zc, service_type, name):
        # SRV/TXT/A changes are read from the cache after browsing.
        pass

    def remove_service(self, zc, service_type, name):
        if service_type == SERVICE_TYPE:
            self.names.pop(name.lower(), None)


def _server(info, local) -> Server | None:
    # A native server binds one IPv4 address. Ignore ambiguous or stale records.
    if (type(info.port) is not int or not 1 <= info.port <= 65535 or info.port == 5201
            or len(info.addresses) != 1 or len(info.text) > 1024):
        return None
    host = str(IPv4Address(info.addresses[0]))
    if host in local or not flow_source._eligible(host):
        return None
    label = info.name[:-len(_SUFFIX)].strip()
    txt = {key.lower(): value for key, value in info.properties.items()}
    if not _KEYS.intersection(txt):
        return Server(label, host, info.port)
    # Flow 0.5 describes the same two wire formats used by Desktop's 0.4 client.
    # Do not fall back to an uncapped test on incomplete or incompatible records.
    if (len(txt) != len(info.properties) or txt.get(b"txtvers") != b"1"
            or not re.fullmatch(rb"[0-9]{1,4}(?:\.[0-9]{1,4}){1,2}", txt.get(b"version") or b"")
            or not re.fullmatch(rb"[1-9]|10", txt.get(b"seconds") or b"")):
        return None
    seconds = int(txt[b"seconds"])
    if (txt.get(b"mode") == b"speed" and txt.get(b"wire") == b"2"
            and seconds == 10 and b"max_bps" not in txt):
        return Server(label, host, info.port, "speed", seconds)
    if (txt.get(b"mode") == b"limited" and txt.get(b"wire") == b"1" and seconds >= 2
            and re.fullmatch(rb"[0-9]{7,9}", txt.get(b"max_bps") or b"")):
        bps = int(txt[b"max_bps"])
        if 1_000_000 <= bps <= 100_000_000:
            return Server(label, host, info.port, "limited", seconds, bps)
    return None


async def _browse(link, source, cancel):
    from zeroconf import BadTypeInNameException, IPVersion, ServiceInfo
    from zeroconf.asyncio import AsyncServiceBrowser, AsyncZeroconf

    instances = _Instances()
    found = {}
    flow_engine.require_live()
    if cancel.is_set():
        return ()
    end = monotonic() + _SECONDS
    async with AsyncZeroconf(interfaces=[source], ip_version=IPVersion.V4Only) as mdns:
        zc = mdns.zeroconf
        # The synchronous API can block waiting for a thread if endpoint setup fails.
        await zc.async_wait_for_start(timeout=1.0)
        if not zc.engine.senders:
            raise OSError("No multicast sender on the selected adapter.")
        flow_engine.require_live()
        if cancel.is_set():
            return ()
        async with AsyncServiceBrowser(zc, SERVICE_TYPE, listener=instances):
            while (remaining := end - monotonic()) > 0:
                await asyncio.sleep(min(remaining, 0.1))
                if cancel.is_set():
                    return ()
                flow_engine.require_live()

        # Flow includes SRV, TXT and A records with its PTR reply. Use this
        # browse's cache only, without per-host probes or cumulative timeouts.
        for name in sorted(instances.names.values()):
            if cancel.is_set():
                return ()
            try:
                info = ServiceInfo(SERVICE_TYPE, name)
                if not info.load_from_cache(zc):
                    continue
                server = _server(info, link.addresses)
            except (BadTypeInNameException, ValueError, TypeError):
                continue
            if server:
                key = (IPv4Address(server.host), server.port)
                prior = found.get(key)
                if key not in found or (prior and not prior.mode and server.mode):
                    found[key] = server
                elif (prior and prior.mode and server.mode
                      and replace(prior, name=server.name) != server):
                    # Never pick a mode when two aliases disagree on test terms.
                    found[key] = None
    return tuple(found[key] for key in sorted(found) if found[key])


def discover(link: Snapshot, source: str, cancel: Event) -> tuple[Server, ...]:
    """Browse only the selected IPv4 interface, on a worker. Cancellation discards results."""
    flow_engine.require_live()
    if source not in flow_source.sources(link):
        raise ValueError("Choose an available IPv4 source on an active adapter.")
    if cancel.is_set():
        return ()
    try:
        servers = asyncio.run(_browse(link, source, cancel))
    except Exception:
        # Dependency and socket errors can contain local paths and addresses.
        flow_engine.require_live()
        if cancel.is_set():
            return ()
    else:
        flow_engine.require_live()
        return () if cancel.is_set() else servers
    raise ValueError("Cannot search this adapter. Check local network access or enter the server IPv4.")
