"""One approved AV run. Keep the selected path under review even during pairing."""

from threading import Event, Lock, Thread
from time import monotonic, time

from flow.engine import Engine

from network import av, flow_engine, flow_path, flow_source
from network.av import live, safety
from network.av.plan import LIMITS


class Job:
    """Only Desktop's probed engine and an explicit local adapter can generate traffic."""

    def __init__(self, binary, iface, emit, *, reviewed=None):
        self.binary, self.iface, self.emit = binary, iface, emit
        self.reviewed = reviewed
        self.stop = Event()
        self.reason = ""
        self._lock = Lock()
        self._used = False

    def cancel(self, reason="Stopped by operator."):
        with self._lock:
            if not self.stop.is_set():
                self.reason = reason
                self.stop.set()

    def finalise(self, document):
        """A Stop between completion and Tk dispatch must also withhold the verdict."""
        if not self.stop.is_set():
            return document
        reason = self.reason or "Stopped by operator."
        trials = [dict(row, reason=reason) if row["status"] == "cancelled" else row
                  for row in document["trials"]]
        return dict(document, trials=trials, outcome="cancelled", reason=reason,
                    highest_clean_mbps=None, confirmed_payload_mbps=None, recommended_mbps=None,
                    headroom_percent=None, ceiling_reached_cleanly=False, fixed_range_mbps=None,
                    profile_verdict="inconclusive", eligible_profiles=[])

    def _progress(self, text):
        if not self.stop.is_set():
            self.emit("av_progress", text)

    def run(self, settings, *, approved, scenario=None, link=None, invitation="", tick=0.04):
        with self._lock:
            if self._used:
                raise ValueError("The AV plan needs fresh approval.")
            self._used = True
        if self.stop.is_set():
            raise ValueError(self.reason or "AV test cancelled.")
        if approved is not True:
            raise ValueError("Confirm an isolated network or a maintenance window for this test.")
        options = dict(approved=True, cancel=self.stop, progress=self._progress)
        if scenario is not None:
            if link is not None or invitation:
                raise ValueError("Keep peer details separate from offline examples.")
            result = av.simulate(settings, scenario, tick=tick, **options)
        else:
            flow_engine.require_live()
            safety.require_live()
            if not isinstance(link, live.Link) or not live.valid_invitation(invitation):
                raise ValueError("Use the private invitation from an AV video path peer.")
            link.validate()
            if not self.binary or not self.binary.stream:
                raise ValueError("Choose a compatible iPerf3 with streaming JSON.")
            engine = Engine(self.binary.path, self.binary.version, self.binary.options)
            result = self._measure(settings, link, engine, invitation, options)
        return self.finalise(result)

    def _measure(self, settings, link, engine, invitation, options):
        start, wall = monotonic(), time()
        last = start
        done = Event()

        def check():
            nonlocal last
            if self.stop.is_set():
                return
            try:
                now = monotonic()
                # A Mac's monotonic clock can pause in sleep. A monitoring gap
                # also breaks continuity, even if the same address reappears.
                if (now - last >= 2 or abs((time() - wall) - (now - start)) >= 2
                        or now - start >= LIMITS["max_wall_s"]):
                    self.cancel("AV deadline reached or path monitoring interrupted.")
                    return
                last = now
                snap = flow_path.snapshot(self.iface, native=True)
                if (link.local_ip not in flow_source.sources(snap) or link.peer_ip in snap.addresses
                        or self.reviewed is None or flow_path.changed(self.reviewed, snap)):
                    self.cancel("Adapter, address or link changed. Review the path again.")
                    return
                # AV binds the IPv4 address on macOS and Windows. A forced
                # device route here could mask a different system source.
                if any(flow_path.route(link.peer_ip, port) != link.local_ip
                       for port in (link.port, link.control_port)):
                    self.cancel("The OS route does not match the selected source.")
            except Exception:
                self.cancel("Could not verify the selected AV path.")

        def watch():
            while not done.wait(0.25) and not self.stop.is_set():
                check()

        check()
        if self.stop.is_set():
            raise ValueError(self.reason)
        watcher = Thread(target=watch, daemon=True)
        watcher.start()
        try:
            result = live.run_client(settings, link, engine, invitation, **options)
        except (ValueError, OSError) as exc:
            if self.stop.is_set():
                raise ValueError(self.reason) from None
            if isinstance(exc, ValueError):
                raise
            raise ValueError("AV pairing failed. Check the peer, ports and invitation.") from None
        finally:
            done.set()
            watcher.join()
        check()
        return result
