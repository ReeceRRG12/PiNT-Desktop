"""Review a native IPv4 path without contacting a server."""

from dataclasses import dataclass
from ipaddress import IPv4Address
import re
from typing import TYPE_CHECKING

from network.flow_path import Snapshot

if TYPE_CHECKING:
    from flow.model import Plan

FLOW_VERSION = "0.6.7"


class SetupError(ValueError):
    """Fixed setup messages safe to display to an operator."""


def _eligible(value):
    if not isinstance(value, str):
        return False
    try:
        address = IPv4Address(value)
    except ValueError:
        return False
    return not (address.packed[0] == 0 or address.is_loopback or
                address.is_multicast or address.is_reserved)


def sources(snapshot: Snapshot) -> tuple[str, ...]:
    """Desktop already omits addresses shared between adapters."""
    if (not isinstance(snapshot, Snapshot) or snapshot.up is not True
            or not isinstance(snapshot.name, str) or not snapshot.name.strip()
            or not isinstance(snapshot.mac, str) or not isinstance(snapshot.addresses, tuple)):
        return ()
    return tuple(address for address in snapshot.addresses if _eligible(address))


@dataclass(frozen=True)
class Review:
    interface: str
    mac: str
    plan: "Plan"
    automatic: bool = False

    def verify(self, snapshot: Snapshot) -> None:
        """Require the same source and reject a destination that has become local."""
        available = sources(snapshot)
        if (self.plan.bind not in available or self.plan.host in available
                or self.interface != snapshot.name or self.mac != snapshot.mac):
            raise SetupError("Adapter or address changed. Review the path again.")

    def check_local(self, snapshot: Snapshot) -> None:
        """Cross-check local assignment using Flow's adapter metadata only."""
        from network import flow_engine

        self.verify(snapshot)
        if not flow_engine.offline():
            try:
                from flow.network import native_path

                plan = self.plan
                path = native_path(plan.host, plan.port, plan.bind)
                if (path["interface"] == self.interface and path["source"] == plan.bind
                        and path["destination"] == plan.host and path["port"] == plan.port
                        and path["family"] == "IPv4"):
                    return
            except Exception:
                pass
        raise SetupError("Could not confirm the local addresses. Check the adapter and peer IPv4.")


def prepare(snapshot: Snapshot, source: str, destination: str, port_text: str, rate=1) -> Review:
    """Only an explicit 'auto' requests a speed test. Zero is never a user rate."""
    available = sources(snapshot)
    if not isinstance(source, str) or source not in available:
        raise SetupError("Choose an available IPv4 source on an active adapter.")
    if not _eligible(destination) or destination in available:
        raise SetupError("Enter the IPv4 address of a different device.")
    port = int(port_text) if isinstance(port_text, str) and re.fullmatch(r"[0-9]{1,5}", port_text) else 0
    if not 1 <= port <= 65535 or port == 5201:
        raise SetupError("Choose a valid native TCP port separate from iPerf3.")
    automatic = type(rate) is str and rate == "auto"
    if not automatic and (type(rate) is not int or not 1 <= rate <= 100):
        raise SetupError("Choose a whole number from 1 to 100 Mbps.")

    try:
        from flow import brand, native
        from flow.model import Plan

        if brand.VERSION == FLOW_VERSION and native.NAME == "PiNT Flow TCP/1" and native.PORT == 5202:
            if automatic:
                plan = native.speed_plan(bind=source, host=destination, port=port)
                if plan != Plan(bind=source, host=destination, port=port, duration=10,
                                direction="sequential", protocol="TCP", streams=1, rate=0):
                    raise ValueError
            else:
                plan = Plan(bind=source, host=destination, port=port, duration=2,
                            direction="sequential", protocol="TCP", streams=1, rate=rate)
            native.validate_plan(plan)
            return Review(snapshot.name, snapshot.mac, plan, automatic)
    except Exception:
        # Do not expose installation paths or validation input in a UI event.
        pass
    raise SetupError(f"PiNT Flow {FLOW_VERSION} could not verify the plan.")
