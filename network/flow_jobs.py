"""Review and execute a single, explicitly authorised Flow job. No Tk calls."""

from dataclasses import asdict, dataclass
from ipaddress import ip_address
import sys
from threading import Event, Thread
from time import monotonic

from network import flow_engine as engine, flow_path as path
from network.flow_records import Leg, Run, parse_interval, parse_leg, utc_now

WINDOWS_UDP_NOTE = "Use one UDP stream with a Windows server. Parallel UDP can time out."


@dataclass(frozen=True)
class Plan:
    host: str
    port: int
    source: str
    direction: str = "sequential"
    protocol: str = "TCP"
    seconds: int = 5
    streams: int = 1
    rate: float = 1
    interval: float = 1

    @property
    def directions(self):
        return ("upload", "download") if self.direction == "sequential" else (self.direction,)

    @property
    def parallel_udp(self):
        return self.protocol == "UDP" and self.streams > 1

    def describe(self):
        direction = ("Quick Test   ·   Upload then download   ·   Two connections"
                     if self.direction == "sequential" else self.direction.title() + " only")
        load = (f"UDP at {self.rate:g} Mbps total" if self.protocol == "UDP"
                else "Uncapped TCP can occupy available capacity")
        return (f"{direction}\n{self.seconds} s per direction   ·   {self.streams} "
                f"stream{'s' if self.streams != 1 else ''}   ·   {load}"
                + (f"\n{WINDOWS_UDP_NOTE}" if self.parallel_udp else ""))

    def args(self, binary, destination, direction, *, device=""):
        if not 0.25 <= self.interval <= min(self.seconds, 10):
            raise ValueError("Interval must be 0.25 to 10 seconds and within the duration.")
        return engine.client_args(binary, destination, self.port, self.source, direction,
                                  self.protocol, self.seconds, self.streams, self.rate, self.interval,
                                  device=device)


@dataclass(frozen=True)
class Review:
    plan: Plan
    link: path.Snapshot
    destination: str
    route: str
    device: str = ""

    def current_route(self):
        return path.route(self.destination, self.plan.port, device=self.device)

    @property
    def local_target(self):
        # A listener on our own Ethernet or Wi-Fi address bypasses that link.
        # Explicit loopback tests can still verify their loopback sockets.
        return (not ip_address(self.destination).is_loopback
                and path.address_matches(self.destination, self.link))

    def warning(self):
        if not self.plan.source:
            return "OS route selected. No adapter bind or switch association."
        if not self.route:
            return "OS route unavailable. Path cannot be verified."
        if not path.same_address(self.route, self.plan.source):
            return "OS source differs. Correct the adapter or explicitly select OS route."
        if self.local_target:
            return "This address belongs to this computer. Use a second device to test the network."
        if self.link.up is None:
            return "Link state unavailable. Adapter verification is limited."
        return ""

    def describe(self):
        return (f"{self.plan.host}  →  {self.destination}   port {self.plan.port}\n"
                f"Adapter   {self.link.name or 'Unverified'}     Bind   {self.plan.source or 'None'}\n"
                f"Device bind   {self.device or 'None'}     OS source   {self.route or 'Unknown'}\n"
                f"{self.warning()}")


def prepare(binary, iface, plan):
    """Pin every candidate. Never probe the listener or silently change bind."""
    engine.require_live()
    # An unbound socket can leave by a different adapter. Do not attribute
    # the picker's link or Port ID to traffic using the OS route.
    link = path.snapshot(iface) if plan.source else path.Snapshot()
    if plan.source and plan.source not in link.addresses:
        raise ValueError("Source address unavailable. Change adapter or choose OS route.")
    # An address bind alone need not select the intended interface when
    # several adapters share a subnet. Predict the same route iPerf3 will use.
    device = (link.name if plan.source and sys.platform == "darwin"
              and "--bind-dev" in binary.options else "")
    reviews = []
    unavailable = False
    for destination in path.resolve(plan.host, plan.port):
        if plan.source and (":" in destination) != (":" in plan.source):
            continue
        for direction in plan.directions:
            plan.args(binary, destination, direction, device=device)
        route = path.route(destination, plan.port, device=device)
        if device and not route:
            unavailable = True
            continue
        reviews.append(Review(plan, link, destination, route, device))
    if not reviews:
        if unavailable:
            raise ValueError(f"No route via {device}. Check the adapter or explicitly choose OS route.")
        raise ValueError("No matching address family. Change source or choose OS route.")
    return reviews


class Job:
    """One foreground process at a time. A separate watcher survives modal UI."""

    def __init__(self, binary, iface, attachment, emit):
        self.binary, self.iface, self.attachment = binary, iface, attachment
        self.emit = emit
        self.stop = Event()
        self.reason = ""
        self._counter_reset = False

    def cancel(self, reason="Stopped by operator."):
        if not self.stop.is_set():
            self.reason = reason
            self.stop.set()

    def _watch(self, done, before, source, review):
        previous = before
        while not done.wait(0.5):
            if self.stop.is_set():
                break
            link_changed = False
            if source:
                now = path.snapshot(self.iface)
                if path.context(previous, now)["counter_reset"]:
                    self._counter_reset = True
                previous = now
                self.attachment.check(now)
                if (not path.address_matches(source, now) or
                        (before.name, before.mac) != (now.name, now.mac)):
                    self.cancel("Bound address lost. Check the link and start again.")
                    break
                link_changed = path.changed(before, now)
            if review and (link_changed or review.current_route() != review.route):
                self.cancel("Link or route changed. Review the path and start again.")

    def _execute(self, args, before, source, timeout, review=None):
        done = Event()
        watcher = Thread(target=self._watch, args=(done, before, source, review), daemon=True)
        watcher.start()
        try:
            if review is None:
                return engine.run(args, self.stop, timeout, None, server=True,
                                  on_server=lambda state, client: self.emit("listener", (state, client)))

            def report(line):
                point = parse_interval(line)
                if point is not None:
                    self.emit("interval", point)

            return engine.run(args, self.stop, timeout, report if self.binary.stream else None)
        finally:
            done.set()
            watcher.join(timeout=1)

    def serve(self, source, port, one_off, timeout=300):
        engine.require_live()
        before = path.snapshot(self.iface)
        if not source or source not in before.addresses:
            raise ValueError("Choose a specific, available address on the selected adapter.")
        args = engine.server_args(self.binary, source, port, one_off)
        return self._execute(args, before, source, timeout)

    def _leg(self, review, direction, offset):
        self._counter_reset = False
        plan, destination = review.plan, review.destination
        start, stamp = monotonic(), utc_now()
        self.emit("direction", direction)
        before = path.snapshot(self.iface) if plan.source else review.link
        port_id = self.attachment.check(before) if plan.source else None
        route = review.current_route()
        leg = Leg(direction=direction, protocol=plan.protocol, status="failed")
        if plan.source and route and not path.same_address(plan.source, route):
            self.cancel("Selected source and OS route differ. Review the path.")
        elif path.changed(review.link, before) or route != review.route:
            self.cancel("Link or route changed since review. Check the adapter and start again.")
        elif not self.stop.is_set():
            args = plan.args(self.binary, destination, direction, device=review.device)
            result = self._execute(args, before, plan.source, plan.seconds + 12, review)
            leg.raw = result.stdout
            if result.status == "completed":
                try:
                    parsed = parse_leg(result.stdout, direction)
                    if parsed.protocol != plan.protocol or parsed.role != "client":
                        raise ValueError("Unexpected protocol or reporting endpoint.")
                    leg = parsed
                except ValueError as exc:
                    leg.warnings.append(str(exc))
            else:
                leg.status = result.status
                leg.warnings.append(result.message or "Check the endpoint and server lifetime.")
                if plan.parallel_udp and result.status == "expired":
                    leg.warnings.append(WINDOWS_UDP_NOTE)
            if result.stderr.strip() and result.status == "completed":
                leg.warnings.append(result.stderr.strip()[:500])
        after = path.snapshot(self.iface) if plan.source else before
        leg.started, leg.ended, leg.elapsed = stamp, utc_now(), monotonic() - start
        changed = (path.changed(before, after) or path.changed(review.link, before)
                   or review.current_route() != review.route or route != review.route)
        if changed:
            self.cancel("Link or route changed. Review the adapter before retrying.")
        if self.reason:
            leg.warnings.append(self.reason)
            if leg.status != "completed":
                leg.status = "cancelled"
        if warning := review.warning():
            leg.warnings.append(warning)
        if (plan.source and leg.local and leg.local != plan.source.partition("%")[0]
                and not path.same_address(leg.local, plan.source)):
            self.cancel("Observed source differs from the requested bind.")
            leg.warnings.append(self.reason)
        use_link = bool(plan.source) and not review.local_target
        verified = bool(use_link and before.up and not changed and not self.reason
                        and path.same_address(plan.source, route)
                        and path.same_address(leg.local, plan.source)
                        and path.same_address(leg.remote, destination))
        link = path.context(before, after, self._counter_reset) if use_link else {}
        leg.context = dict(link, verified=verified, route=route,
                           bind=plan.source, family="IPv6" if ":" in destination else "IPv4",
                           destination=destination, offset_s=offset)
        if leg.context.get("counter_reset"):
            leg.warnings.append("Counter reset or wrap. Interface deltas unavailable.")
        if use_link and (changed or (self.reason and "link" in self.reason.lower())):
            leg.context["link_changed"] = True
        if not verified:
            leg.warnings.append("Selected adapter unverified.")
        elif port_id and self.attachment.check(after) == port_id:
            leg.context.update(port_id)
        return leg

    def client(self, review, endpoint_id, warnings=()):
        engine.require_live()
        plan = review.plan
        start = monotonic()
        record = Run(adapter=review.link.name, protocol=plan.protocol, target=plan.host,
                     port=plan.port, engine=self.binary.version, started=utc_now(),
                     settings=dict(asdict(plan), endpoint_id=endpoint_id), warnings=list(warnings))
        for direction in plan.directions:
            if self.stop.is_set() and record.legs:
                break
            try:
                leg = self._leg(review, direction, monotonic() - start)
            except (OSError, ValueError) as exc:
                leg = Leg(direction=direction, protocol=plan.protocol, status="failed",
                          warnings=[str(exc)])
            record.legs.append(leg)
            self.emit("leg", leg)
            if leg.status != "completed":
                break
        completed = sum(leg.status == "completed" for leg in record.legs)
        if completed == len(plan.directions) and not self.stop.is_set():
            record.status = "completed"
        elif completed:
            record.status = "partial"
        else:
            record.status = "cancelled" if self.stop.is_set() else "failed"
        if self.reason:
            record.warnings.append(self.reason)
        record.ended, record.elapsed = utc_now(), monotonic() - start
        return record
