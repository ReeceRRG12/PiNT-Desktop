"""One reviewed native Flow client run. Never retry or switch engines."""

from dataclasses import asdict
from importlib import metadata
from math import isclose
from threading import Event, Lock
from time import monotonic, time

from network import flow_engine
from network.flow_native import read_native
from network.flow_records import Run
from network.flow_source import FLOW_VERSION, Review, prepare

_ENGINE = "PiNT Flow TCP/1"
_PORT = 5202
_UNAVAILABLE = f"The PiNT Flow {FLOW_VERSION} simulation is unavailable in this installation."
_CANCELLED = "Simulation cancelled."
_REASONS = ("Stopped by operator.", "Session cleared.", "Closing PiNT.",
            "Adapter changed. Review the path before starting again.")


def _release():
    try:
        if metadata.version("pint-flow") != FLOW_VERSION:
            return None
        from flow import brand, native

        if (brand.NAME == "PiNT Flow" and brand.VERSION == FLOW_VERSION
                and native.NAME == _ENGINE and native.PORT == _PORT):
            return native
    except Exception:
        # Dependency diagnostics can contain local paths or installation details.
        return None
    return None


def _simulation():
    if _release() is not None:
        try:
            from flow.simulation import simulate
            if callable(simulate):
                return simulate
        except Exception:
            pass
    return None


def availability() -> str:
    return "" if _simulation() is not None else _UNAVAILABLE


def server_availability() -> str:
    if flow_engine.offline():
        return flow_engine.OFFLINE_NOTICE
    try:
        native = _release()
        if native and all(callable(getattr(native, name, None)) for name in ("run_ip", "speed_plan")):
            from flow import safety
            return flow_engine.OFFLINE_NOTICE if safety.OFFLINE_NOTICE else ""
    except Exception:
        pass
    return f"The PiNT Flow {FLOW_VERSION} client is unavailable in this installation."


def _require(ok):
    if not ok:
        raise ValueError("Unexpected Flow evidence.")


def _receiver(direction, leg, summary, windows, plan):
    """Reconcile contiguous receiver windows with the reviewed load and duration."""
    from flow.native_protocol import window_fits

    timing = leg["receiver_timing"][direction]
    bps = plan.rate * 1_000_000
    _require(leg["direction"] == direction and leg["repetition"] == 1
             and type(leg["rate_bps"]) is int and leg["rate_bps"] == bps
             and type(leg["byte_limit"]) is int and leg["byte_limit"] == bps * plan.duration // 8)
    _require(timing["method"] == "receiver-window" and timing["origin"] == leg["start"]
             and 0 <= leg["start"] == windows[0]["start"] and windows[-1]["end"] == leg["end"])
    for row in (summary, *windows):
        _require(row["direction"] == direction and row["role"] == "receiver"
                 and row["repetition"] == 1)
    for row in windows:
        _require(not row["omitted"] and row["timing_source"] == "receiver-window"
                 and row["timing_uncertainty_ms"] == timing["uncertainty_ms"])
    for row, following in zip(windows, windows[1:]):
        _require(row["seconds"] == 1 and row["end"] == following["start"])
    _require(isclose(sum(row["seconds"] for row in windows), summary["seconds"])
             and window_fits(summary["seconds"], plan.duration)
             and 0 < summary["bytes"] == sum(row["bytes"] for row in windows))
    if bps:
        _require(windows[0]["bytes"] <= plan.rate * 131_250  # One second plus five 10 ms slots.
                 and summary["bytes"] <= leg["byte_limit"])


def _result(doc, review=None) -> Run:
    from flow.model import Plan, revision

    live = review is not None
    plan = review.plan if live else Plan(port=_PORT, bind="192.0.2.50", host="192.0.2.51",
                                         duration=2, rate=1, direction="sequential")
    _require(doc["schema"] == "network.run/1" and doc["source"] == ("live" if live else "simulated")
             and doc["app"] == FLOW_VERSION and doc["role"] == "client"
             and doc["profile"] == doc["engine"] == _ENGINE
             and doc["config"] == asdict(plan) and doc["profile_revision"] == revision(plan))
    if not live:
        _require(doc["host"] == "Simulation" and doc["os"] == "In memory")
    # The engine may stop during setup or during finalisation after both legs.
    success = "completed" if live else "simulated"
    allowed = {success: (2,), "partial": (1, 2), "failed": (0,), "cancelled": (0, 1, 2)}
    count = len(doc["summaries"])
    _require(count in allowed[doc["outcome"]] and len(doc["legs"]) == count
             and len(doc["intervals"]) == plan.duration * count)
    if count or "observed" in doc or "path" in doc:
        path = doc["path"]
        _require(path["family"] == "IPv4" and path["source"] == plan.bind
                 and path["destination"] == plan.host)
        if live:
            _require(path["interface"] == review.interface and path["port"] == plan.port
                     and path["kind"] not in ("Simulation", "Loopback")
                     and path["bind"] == plan.bind and path["host"] == plan.host)
        else:
            _require(path["kind"] == "Simulation" and path["interface"] == "Memory")
    if count or "observed" in doc:
        _require(doc["observed"] == dict(source=plan.bind, destination=plan.host, port=plan.port))
    record = read_native(doc)
    for i, leg in enumerate(doc["legs"]):
        _require(leg["observed"] == doc["observed"])
        start = i * plan.duration
        _receiver(plan.legs[i], leg, doc["summaries"][i], doc["intervals"][start:start + plan.duration], plan)
        if live:
            record.adapter = review.interface
            record.legs[i].local, record.legs[i].remote = plan.bind, plan.host
            record.legs[i].remote_port = plan.port
    return record


class NativeJob:
    """The worker consumes one explicit job. Only server() can authorise a connection."""

    def __init__(self):
        self.stop = Event()
        self.reason = ""
        self._lock = Lock()
        self._used = False
        self.phase = "Connecting"
        self._opened, self._wall = monotonic(), time()
        self._review = self._current = None

    @classmethod
    def server(cls, review, current):
        error = server_availability()
        if error:
            raise ValueError(error)
        job = cls()
        job._review, job._current = review, current
        try:
            job._verify_server()
            return job
        except Exception:
            pass
        raise ValueError("Check the selected adapter, address and server settings.")

    def _verify_server(self):
        from flow import native

        _require(type(self._review) is Review)
        snapshot, plan = self._current(), self._review.plan
        rate = "auto" if self._review.automatic else plan.rate
        _require(self._review == prepare(snapshot, plan.bind, plan.host, str(plan.port), rate))
        native.validate_plan(plan)
        self._review.check_local(snapshot)

    @property
    def planned_seconds(self):
        return 2 * self._review.plan.duration if self._review is not None else 4

    @property
    def rate_limit(self):
        return self._review.plan.rate if self._review is not None else None

    def cancel(self, reason="Stopped by operator."):
        with self._lock:
            if not self.stop.is_set():
                self.reason = reason if reason in _REASONS else self._cancelled()
                self.stop.set()

    def _cancelled(self):
        return "Test cancelled." if self._review is not None else _CANCELLED

    def run(self) -> Run:
        with self._lock:
            if self._used:
                raise ValueError("This review has already been used.")
            self._used = True
        return self._run()

    def _check_review(self):
        age, wall_age = monotonic() - self._opened, time() - self._wall
        if not (0 <= age < 120 and 0 <= wall_age < 120 and abs(age - wall_age) <= 1):
            raise ValueError("Flow review expired. Review again.")
        if self.stop.is_set():
            raise ValueError(self.reason or self._cancelled())

    def _run_server(self):
        from flow import native

        self._verify_server()
        _require(not server_availability())
        self._check_review()
        # Publish only the phase. Receiver rates still go through full result
        # validation before they reach the UI or the session.
        plan = self._review.plan
        directions = iter(plan.legs)

        def progress(kind, row):
            if kind != "phase" or self.stop.is_set():
                return
            if row["name"] == "measured":
                self.phase = next(directions).title()
            elif row["name"] == "finalising":
                self.phase = "Finalising"

        doc = native.run_ip(plan, self.stop, emit=progress)
        doc.pop("raw", None)
        if doc["outcome"] != "completed":
            doc["warnings"] = []  # The library can include raw exception messages.
        return doc

    def _run(self) -> Run:
        live = self._review is not None
        if live:
            error = server_availability()
            if error:
                raise ValueError(error)
        else:
            simulate = _simulation()
            if simulate is None:
                raise ValueError(_UNAVAILABLE)
        self._check_review()

        error = "The PiNT Flow simulation failed."
        try:
            if live:
                error = "Test stopped. Check the selected adapter and the Flow server."
                doc = self._run_server()
            else:
                doc = simulate(cancel=self.stop)
            error = ("PiNT Flow returned invalid test evidence." if live
                     else "PiNT Flow returned invalid simulation evidence.")
            record = _result(doc, self._review)
        except Exception:
            pass
        else:
            with self._lock:
                if self.stop.is_set():
                    record.status = doc["outcome"] = "cancelled"
                if record.status not in ("simulated", "completed"):
                    # Failure warnings may include a raw exception from the engine.
                    subject = "test" if live else "simulation"
                    message = self.reason or {
                        "failed": f"The {subject} failed.",
                        "partial": f"The {subject} ended before final confirmation.",
                        "cancelled": self._cancelled(),
                    }[record.status]
                    record.warnings = doc["warnings"] = [message]
                return record
        # Keep the original exception and its context out of UI events.
        raise ValueError(self.reason or error)
