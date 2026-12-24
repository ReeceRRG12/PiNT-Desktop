"""Movement shared by every page. Anything that moves is a signal on a line.

All of it can be turned off in Settings, and starts off if the computer asks for less movement.
It also stops while a speed test runs, because drawing takes time away from the measurement.
"""

from time import perf_counter
from tkinter import TclError

FRAME = 16  # Milliseconds, about 60 pictures a second, for short movements.
SLOW_FRAME = 32  # For lights that repeat while something runs. On macOS, each picture redraws the whole window.

_allowed, _held = True, False


def allow(on):
    global _allowed
    _allowed = bool(on)


def allowed():
    return _allowed


def hold(on):
    """Keep still while something is being measured."""
    global _held
    _held = bool(on)


def moving():
    return _allowed and not _held


def ease(t):
    """Start fast and settle gently."""
    return 1 - (1 - t) ** 3


def glide(t):
    """Start and finish gently."""
    return t * t * (3 - 2 * t)


def mix(first, second, t):
    """Blend two #RRGGBB colours."""
    pairs = ((int(first[i:i + 2], 16), int(second[i:i + 2], 16)) for i in (1, 3, 5))
    return "#" + "".join(f"{round(a + (b - a) * t):02X}" for a, b in pairs)


def _next_frame(every):
    """Milliseconds until a frame that everything moving shares, so the window is drawn once for all of it."""
    wait = every - perf_counter() * 1000 % every
    return round(wait if wait > every / 4 else wait + every)


def animate(widget, milliseconds, step, done=None, curve=ease, every=FRAME):
    """Call step with values from 0 to 1, then done. Return a function that stops it early.

    With movement off, it goes straight to the end.
    """
    # The window keeps the timer, because a widget that closes part way through would lose it.
    window, timer, started = widget._root(), [None], perf_counter()

    def frame():
        timer[0] = None
        try:
            if not widget.winfo_exists():
                return
            t = min(1.0, (perf_counter() - started) * 1000 / milliseconds) if moving() else 1.0
            step(curve(t))
            if t < 1:
                timer[0] = window.after(_next_frame(every), frame)
            elif done:
                done()
        except TclError:
            pass  # The window closed part way through.

    def stop():
        if timer[0] is not None:
            window.after_cancel(timer[0])
            timer[0] = None

    frame()
    return stop
