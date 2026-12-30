"""One worker token per tool. Only Tk can accept a queued result."""

from threading import Event


def generations(tab):
    state = tab._state
    return (getattr(state, "adapter_generation", 0),
            getattr(getattr(state, "session", None), "generation", 0))


class Run:
    def __init__(self, tab):
        invalidate(tab)
        self.generation = generations(tab)
        self.cancel = Event()
        tab._run = self

    def current(self, tab):
        return (self is tab._run and not self.cancel.is_set()
                and self.generation == generations(tab))


def invalidate(tab):
    previous = getattr(tab, "_run", None)
    if previous is not None:
        previous.cancel.set()
    tab._run = None


def post(tab, run, callback, *args):
    """Check again on delivery, even if Tk was busy during cancellation."""
    if run is None:
        tab._root.after(0, callback, *args)
        return

    def deliver():
        if run.current(tab):
            callback(*args)

    if not run.cancel.is_set():
        tab._root.after(0, deliver)
