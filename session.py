from datetime import datetime

from network.discovery import address_text


_MAX_NATIVE_BYTES = 32 << 20


class SessionManager:
    """
    Holds all scan results captured during the current PiNT session.
    Results are accumulated in memory and can be exported at any time.
    """

    def __init__(self):
        self.port_scans  = []   # LLDP/CDP/FDP results
        self.ip_snapshots = []  # IP Info results
        self.mdns_scans  = []   # mDNS results
        self.flow_runs = []
        self.av_runs = []
        self.generation = 0
        self._native_bytes = 0
        self._listeners  = []   # UI callbacks to notify on change

    # ── Registration ─────────────────────────────────────────

    def register_listener(self, callback):
        """Register a function to call whenever the session changes."""
        self._listeners.append(callback)

    def _notify(self):
        for cb in self._listeners:
            try:
                cb()
            except Exception:
                pass

    # ── Adding results ────────────────────────────────────────

    def add_port_scan(self, device: dict, *, adapter="", observed_at=""):
        """Log an LLDP/CDP/FDP scan result."""
        # CDP and FDP report a hardware model and a software version. Keep both.
        model = " / ".join(filter(None, (device.get("model"), device.get("description"))))
        entry = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "protocol":  device.get("protocol", "Unknown"),
            "switch":    device.get("name", "Unknown"),
            "port":      device.get("port", "Unknown"),
            "port_detail": device.get("port_detail", ""),
            "model":     model or "Unknown",
            "ip":        address_text(device),
            "vlan":      device.get("vlan", "Unknown"),
            "adapter": adapter,
            "observed_at": observed_at,
        }
        self.port_scans.append(entry)
        self._notify()

    def add_ip_snapshot(self, ip_data: dict, dhcp_opts: list):
        """Log an IP Info scan result."""
        entry = {
            "timestamp":      datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "adapter":        ip_data.get("adapter", "Unknown"),
            "hostname":       ip_data.get("hostname", "Unknown"),
            "mac":            ip_data.get("mac", "Unknown"),
            "ip":             ip_data.get("ip", "Unknown"),
            "subnet":         ip_data.get("subnet", "Unknown"),
            "gateway":        ip_data.get("gateway", "Unknown"),
            "dns":            ", ".join(ip_data.get("dns", [])),
            "domain":         ip_data.get("domain", "Unknown"),
            "dhcp_enabled":   ip_data.get("dhcp_enabled"),
            "dhcp_server":    ip_data.get("dhcp_server", "Unknown"),
            "lease_obtained": ip_data.get("lease_obtained", "Unknown"),
            "lease_expires":  ip_data.get("lease_expires", "Unknown"),
            "dhcp_options":   dhcp_opts,   # list of (num, label, value, flag)
        }
        self.ip_snapshots.append(entry)
        self._notify()

    def add_mdns_scan(self, devices: list, *, adapter=""):
        """Log an mDNS scan result (entire device list as one session entry)."""
        if not devices:
            return
        entry = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "adapter": adapter,
            "devices":   list(devices),   # snapshot copy
        }
        self.mdns_scans.append(entry)
        self._notify()

    @property
    def native_full(self):
        return self._native_bytes >= _MAX_NATIVE_BYTES

    def add_flow(self, runs, generation):
        """Commit a complete import or one job, atomically on the UI thread."""
        import json
        from network.flow_exchange import MAX_RUNS
        if generation != self.generation:
            return False
        ids = {run.id for run in self.flow_runs}
        for run in runs:
            if run.id in ids:
                raise ValueError("Duplicate Flow ID. The session has not changed.")
            ids.add(run.id)
        size = sum(len(json.dumps(run.native, ensure_ascii=False).encode())
                   for run in runs if run.native)
        if len(ids) > MAX_RUNS or size + self._native_bytes > _MAX_NATIVE_BYTES:
            raise ValueError("Flow session full. Export and clear before adding results.")
        self._native_bytes += size
        self.flow_runs.extend(runs)
        # Keep the most recent 16 MiB of complete raw legs without losing metrics.
        remaining = 16 << 20
        for run in reversed(self.flow_runs):
            for leg in reversed(run.legs):
                if leg.raw:
                    remaining -= len(leg.raw.encode())
                    if remaining < 0:
                        leg.raw = ""
                        leg.warnings.append("Original output removed at the session memory limit.")
        self._notify()
        return True

    def add_av(self, record, generation):
        from network.flow_exchange import MAX_RUNS
        if generation != self.generation:
            return False
        if len(self.av_runs) >= MAX_RUNS:
            raise ValueError("AV history full. Export and clear the session first.")
        self.av_runs.append(record)
        self._notify()
        return True

    # ── Queries ───────────────────────────────────────────────

    def total_entries(self):
        return (len(self.port_scans) + len(self.ip_snapshots) + len(self.mdns_scans)
                + len(self.flow_runs) + len(self.av_runs))

    def has_data(self):
        return self.total_entries() > 0

    def clear(self):
        self.generation += 1
        self.flow_runs.clear()
        self.av_runs.clear()
        self._native_bytes = 0
        self.port_scans.clear()
        self.ip_snapshots.clear()
        self.mdns_scans.clear()
        self._notify()
