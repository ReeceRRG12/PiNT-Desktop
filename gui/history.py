"""A strip of bars that shows how something has gone, newest on the right."""

from gui import motion, theme
from gui.draw import Drawn

LEVELS = {"good": (theme.SUCCESS, 0.45), "warn": (theme.WARNING, 0.75), "bad": (theme.ERROR, 1.0),
          "dim": (theme.FG_HINT, 0.2)}
_KEEP = 600


class History(Drawn):
    """One bar for each reading. Trouble stands taller, so it is easy to spot."""

    def __init__(self, parent, height=112):
        super().__init__(parent, theme.PANEL, height=height)
        self._readings, self._stop = [], lambda: None

    def reset(self):
        self._readings.clear()
        self.paint()

    def add(self, level):
        self._readings = [*self._readings[1 - _KEEP:], level]
        self.paint(arriving=True)

    def show(self, levels):
        """Show these readings instead. If they only follow on, the newest one rises as usual."""
        levels = list(levels[-_KEEP:])
        if levels != self._readings:
            grown = len(levels) == len(self._readings) + 1
            self._readings = levels
            self.paint(arriving=grown)

    def paint(self, arriving=False):
        self._stop()
        self.clear()
        width, height, px = self.winfo_width(), self.winfo_height(), self.px
        if width <= 1:
            return
        step, bar = px(9), px(5)
        self.create_rectangle(0, height - px(1), width, height, fill=theme.DIVIDER, outline="")
        for back, level in enumerate(reversed(self._readings[-(width // step):])):
            colour, share = LEVELS[level]
            x, room = width - back * step - bar, height - px(3)
            item = self.create_rectangle(x, room * (1 - share), x + bar, room, fill=colour, outline="")
            if arriving and not back:
                newest, top = item, room * (1 - share)
                self._stop = motion.animate(self, 260, lambda t: self.coords(
                    newest, width - bar, room - (room - top) * t, width, room))
