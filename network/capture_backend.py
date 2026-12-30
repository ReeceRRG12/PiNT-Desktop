"""Load Scapy lazily, after Windows startup has left the launch folder.

Scapy 2.7 registers providers and consults them during import. Install the
read-only policy at registration, including providers used for later reloads.
"""

from scapy.interfaces import conf


def service_running():
    try:
        from scapy.arch.windows import pcap_service_status
        return conf.use_pcap and pcap_service_status()
    except (OSError, KeyError, TypeError, ImportError):
        return False


def _restrict(provider):
    if provider.__name__ == "WindowsInterfacesProvider":
        # Even the non-interactive fallback attempts a service start.
        provider._pcap_check = staticmethod(lambda: None)
        reload_interfaces = provider.reload

        def read_only(self):
            return reload_interfaces(self) if service_running() else {}

        provider.reload = read_only
    elif provider.__name__ == "BPFInterfaceProvider":
        # Scapy otherwise opens /dev/bpf to test a default interface.
        # Defer the actual access check to the requested capture.
        provider._is_valid = lambda self, dev: bool(dev.flags & 1)


def _load():
    interfaces = conf.ifaces
    register = interfaces.register_provider

    def register_safe(provider):
        _restrict(provider)
        register(provider)

    interfaces.register_provider = register_safe
    try:
        import scapy.all
        return scapy.all
    finally:
        del interfaces.register_provider


scapy = _load()
