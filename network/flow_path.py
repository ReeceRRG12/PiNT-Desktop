"""Local adapter snapshots and deliberate, connection-free Flow path checks."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from ipaddress import ip_address
import re
import socket
import sys
import threading
import time
import uuid

import psutil

from network import flow_engine as engine
from network.platform_info import link_state, real_mac
from network.fdp_parser import remaining_hold


def _unicast(ip):
    address = getattr(ip, 'ipv4_mapped', None) or ip
    return not (address.is_unspecified or address.is_multicast or
                str(address) == '255.255.255.255')


def validate_target(host):
    """Validate syntax without a DNS lookup, including explicit IPv6 zones."""
    message = 'Enter a hostname or unicast IP address without a port.'
    if not isinstance(host, str) or not host.strip() or len(host) > 254:
        raise ValueError(message)
    host = host.strip()
    address, sep, zone = host.partition('%')
    try:
        ip = ip_address(address)
    except ValueError:
        # Reject legacy inet_aton syntax (e.g. 127.1, octal or 0x7f000001).
        name = host.removesuffix('.')
        if (len(name) > 253 or
                re.fullmatch(r'(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:\.(?:0[xX][0-9a-fA-F]+|[0-9]+))*', name) or
                not all(re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', part)
                        for part in name.split('.'))):
            raise ValueError(message) from None
        return host

    if not _unicast(ip):
        raise ValueError(message)
    needs_zone = ip.version == 6 and ip.is_link_local
    if needs_zone and not sep:
        raise ValueError('Include the IPv6 interface scope, such as %en0 or %12.')
    if sep and (not needs_zone or not re.fullmatch(r'[a-zA-Z0-9_.-]{1,64}', zone) or
                (zone.isdecimal() and not 0 < int(zone) < 2**32)):
        raise ValueError('Invalid IPv6 interface scope.')
    return str(ip) + sep + zone


def _scope_index(zone):
    if not zone:
        raise ValueError('Missing IPv6 scope.')
    if zone.isdecimal():
        return int(zone)
    try:
        return socket.if_nametoindex(zone)
    except OSError:
        if sys.platform != 'win32':
            raise
        # Windows socket.if_nametoindex accepts an interface name, whereas
        # psutil identifies adapters by their Windows interface alias.
        import ctypes
        api = ctypes.windll.iphlpapi
        luid = ctypes.c_uint64()
        index = ctypes.c_uint32()
        if (api.ConvertInterfaceAliasToLuid(zone, ctypes.byref(luid)) or
                api.ConvertInterfaceLuidToIndex(ctypes.byref(luid), ctypes.byref(index))):
            raise ValueError('Unknown IPv6 interface scope.') from None
        return index.value


def _numeric(address, zone=''):
    """Normalise numeric addresses, preserving link-local scope for binding."""
    ip = ip_address(address)
    if not _unicast(ip):
        raise ValueError('A unicast address is required.')
    if ip.version == 6 and ip.is_link_local:
        index = _scope_index(ip.scope_id or str(zone))
        if not 0 < index < 2**32:
            raise ValueError('Missing IPv6 scope.')
        return f'{str(ip).split("%")[0]}%{index}'
    return str(ip)


def resolve(host, port):
    """Called by the preparation worker only. Retain distinct candidates."""
    engine.require_live()
    host = validate_target(host)
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError('Choose a port from 1 to 65535.')
    try:
        ip_address(host)
    except ValueError:
        pass
    else:
        try:
            return [_numeric(host)]
        except OSError:
            raise ValueError('Unknown IPv6 interface scope.') from None

    candidates = []
    for family, _, _, _, peer in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        try:
            value = _numeric(peer[0], peer[3] if family == socket.AF_INET6 else '')
        except (OSError, ValueError):
            continue
        if value not in candidates:
            candidates.append(value)
    if not candidates:
        raise ValueError('No usable unicast address found for this destination.')
    return candidates


def route(target, port, *, device=''):
    """Ask the kernel for its preferred source. UDP connect sends no payload
    and cannot consume a one-off TCP listener. Scope only this socket to the
    reviewed device. Do not bind the source IP, which would mask a mismatch.
    """
    engine.require_live()
    try:
        address, _, zone = _numeric(target).partition('%')
        v6 = ':' in address
        peer = (address, port, 0, int(zone or 0)) if v6 else (address, port)
        with socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM) as sock:
            if device:
                if sys.platform != 'darwin':
                    return ''
                index = socket.if_nametoindex(device)
                if not index or (zone and int(zone) != index):
                    return ''
                # Darwin netinet/in.h and netinet6/in6.h. Some Python
                # builds omit these constants even when the OS supports them.
                if v6:
                    sock.setsockopt(socket.IPPROTO_IPV6, getattr(socket, 'IPV6_BOUND_IF', 125), index)
                else:
                    sock.setsockopt(socket.IPPROTO_IP, getattr(socket, 'IP_BOUND_IF', 25), index)
            sock.connect(peer)
            local = sock.getsockname()
            return _numeric(local[0], (local[3] or zone) if v6 else '')
    except (OSError, ValueError, OverflowError):
        return ''


def same_address(a, b):
    try:
        return _numeric(a) == _numeric(b)
    except (OSError, ValueError):
        return False


def address_matches(address, snap):
    return any(same_address(address, item) for item in snap.addresses)


def _mac(value):
    compact = str(value or '').replace(':', '').replace('-', '').lower()
    return compact if re.fullmatch('[a-f0-9]{12}', compact) and int(compact, 16) else ''


def _windows_alias(identifier):
    import ctypes
    guid = uuid.UUID(identifier).bytes_le
    api = ctypes.windll.iphlpapi
    luid = ctypes.c_uint64()
    alias = ctypes.create_unicode_buffer(257)
    if (api.ConvertInterfaceGuidToLuid(guid, ctypes.byref(luid)) or
            api.ConvertInterfaceLuidToAlias(ctypes.byref(luid), alias, len(alias))):
        return ''
    return alias.value


def _native_name(selected, adapters, link_family, *, exact=False):
    if not selected or selected in adapters:
        return selected or ''
    if sys.platform == 'darwin' and re.fullmatch(r'[a-z]+[0-9]+', selected):
        # A BSD device that disappeared must not follow a cached Scapy IP.
        return ''
    guid = re.search(r'\{([^}]+)\}', selected)
    if guid and sys.platform == 'win32':
        # A removed GUID must not fall through to an adapter reusing its IP.
        alias = _windows_alias(guid.group(1))
        return alias if alias in adapters else ''
    if exact:
        # Native review must never infer a new adapter from cached capture data.
        return ''
    try:
        from network.capture_backend import scapy
        conf = scapy.conf
        iface = conf.ifaces.get(selected)
    except Exception:
        return ''
    name = getattr(iface, 'name', '')
    if name and name in adapters:
        return name
    mac = _mac(getattr(iface, 'mac', ''))
    ip = getattr(iface, 'ip', '')
    if mac:
        matches = [key for key, rows in adapters.items() if any(
            row.family == link_family and _mac(row.address) == mac for row in rows)]
    elif ip and ip != '0.0.0.0':
        matches = [key for key, rows in adapters.items() if any(
            row.family == socket.AF_INET and row.address == ip for row in rows)]
    else:
        return ''
    return matches[0] if len(matches) == 1 else ''


@dataclass(frozen=True)
class Snapshot:
    name: str = ''
    addresses: tuple[str, ...] = ()
    up: bool | None = None
    speed_mbps: int | None = None
    duplex: str | None = None
    mac: str = ''
    counters: dict = field(default_factory=dict)
    utc: str = field(default_factory=lambda: datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))


def _addresses(adapters, *, ipv4_only=False):
    # Never claim an interface from an ambiguous bind address.
    owners = {}
    for name, rows in adapters.items():
        for row in rows:
            if row.family == socket.AF_INET or (not ipv4_only and row.family == socket.AF_INET6):
                try:
                    address = _numeric(row.address, name)
                except (OSError, ValueError):
                    continue
                owners.setdefault(address, set()).add(name)
    return owners


_COUNTERS = ('bytes_sent', 'bytes_recv', 'errin', 'errout', 'dropin', 'dropout')


def snapshot(iface, *, native=False):
    """Native preview needs only an exact adapter, its state and unique IPv4 addresses."""
    if not iface or (native and engine.offline()):
        return Snapshot()
    try:
        adapters = psutil.net_if_addrs()
        name = _native_name(iface, adapters, psutil.AF_LINK, exact=native)
    except (psutil.Error, OSError, AttributeError, ValueError):
        return Snapshot()
    if not name:
        return Snapshot()

    mac = next((_mac(row.address) for row in adapters[name] if row.family == psutil.AF_LINK), '')
    up = speed = duplex = None
    try:
        stat = psutil.net_if_stats().get(name)
        if stat is not None:
            up, speed, duplex = link_state(name, stat)
    except (psutil.Error, OSError, ValueError):
        pass
    addresses = () if up is False else tuple(
        address for address, owners in _addresses(adapters, ipv4_only=native).items() if owners == {name})
    if native:
        return Snapshot(name, addresses, up, mac=mac)
    counters = {}
    try:
        current = psutil.net_io_counters(pernic=True, nowrap=False).get(name)
        if current:
            for key in _COUNTERS:
                value = getattr(current, key, None)
                if value is not None and value >= 0 and not (sys.platform == 'darwin' and key == 'dropout'):
                    counters[key] = value
    except (psutil.Error, OSError, ValueError):
        pass
    return Snapshot(name, addresses, up, speed, duplex, mac, counters)


def fallback_interfaces():
    """Picker rows for ordinary sockets when capture enumeration is absent."""
    try:
        adapters = psutil.net_if_addrs()
        owners = _addresses(adapters)
    except (psutil.Error, OSError, ValueError):
        return []
    try:
        stats = psutil.net_if_stats()
    except (psutil.Error, OSError, ValueError):
        stats = {}
    result = []
    for name, rows in adapters.items():
        if name in stats and not stats[name].isup:
            continue
        addresses = [ip for ip, names in owners.items() if names == {name} and not ip_address(ip).is_loopback]
        if addresses:
            mac = next((row.address for row in rows if row.family == psutil.AF_LINK), '')
            result.append(dict(name=name, description=name, ip=addresses[0], mac=real_mac(name, mac),
                               type='OS adapter', recommended=False))
    return result


def changed(before, after):
    return (before.name != after.name or set(before.addresses) != set(after.addresses) or
            before.mac != after.mac or before.up != after.up or
            before.speed_mbps != after.speed_mbps or before.duplex != after.duplex)


def context(before, after, reset_seen=False):
    same_adapter = (before.name, before.mac) == (after.name, after.mac)
    common = before.counters.keys() & after.counters.keys() if same_adapter else set()
    reset = reset_seen or (any(after.counters[k] < before.counters[k] for k in common) if common else None)
    deltas = {k: after.counters[k] - before.counters[k]
              if k in common and not reset else None for k in _COUNTERS}
    return dict(adapter=before.name, link_start_utc=before.utc, link_end_utc=after.utc,
                link_up=before.up, link_mbps=before.speed_mbps, duplex=before.duplex,
                link_changed=changed(before, after), counter_reset=reset, **deltas)


class Attachment:
    """Only associate a recent Port ID result while the same link is observed.

    Polling can miss brief changes. A gap, reset or sleep invalidates evidence
    even if the original address has returned by the next observation.
    """
    def __init__(self):
        self._lock = threading.Lock()
        self._last = None

    @property
    def active(self):
        with self._lock:
            return self._last is not None

    def clear(self):
        with self._lock:
            self._last = None

    def record(self, snap, data):
        with self._lock:
            self._last = None
            # The callback can sit in Tk's event queue across a sleep.
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(snap.utc)).total_seconds()
            if (not snap.name or not snap.up or not snap.mac or not snap.addresses or
                    not 0 <= age <= 5 or
                    data.get('protocol') not in ('LLDP', 'CDP', 'FDP') or
                    data.get('port') in (None, '', 'Unknown')):
                return
            self._wall = time.time()
            self._fdp_hold = None
            if data['protocol'] == 'FDP':
                self._fdp_hold = remaining_hold(data, self._wall)
                if not self._fdp_hold:
                    return
                self._expires_at = data['expires_at']
            self._last = snap
            self._start = self._poll = time.monotonic()
            self._data = dict(switch=data.get('name', ''), switch_port=data['port'],
                              vlan=data.get('vlan'), switch_protocol=data['protocol'],
                              port_observed_utc=data.get('observed_at') or snap.utc, port_adapter=snap.name)

    def check(self, snap):
        with self._lock:
            if self._last is None:
                return {}
            now, wall = time.monotonic(), time.time()
            if (not 0 <= now - self._poll <= 5 or not 0 <= wall - self._wall <= 5 or
                    now - self._start > 90 or
                    (self._fdp_hold is not None and
                     (now - self._start >= self._fdp_hold or wall >= self._expires_at)) or
                    changed(self._last, snap) or
                    context(self._last, snap)['counter_reset']):
                self._last = None
                return {}
            self._last, self._poll, self._wall = snap, now, wall
            return self._data.copy()
