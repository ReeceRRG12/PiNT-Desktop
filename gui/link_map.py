"""The cable between this computer and its switch, for Port ID."""

from gui import motion, theme
from gui.draw import Drawn, Icon, Pill, comet, glow

_PULSES = 3


class LinkMap(Drawn):
    """Pulses arrive from the switch while PiNT listens. The cable lights up once it is identified."""

    def __init__(self, parent):
        super().__init__(parent, theme.PANEL, height=88)
        self._state, self._note, self._switch, self._left = "idle", "Not identified yet", "Your switch", 0
        self._stop_move = self._stop_count = lambda: None

    def idle(self):
        self._show("idle", "Not identified yet", "Your switch")

    def listen(self, seconds):
        self._show("listening", "", "Your switch")
        self._left = seconds
        self._count()

    def found(self, protocol, switch):
        self._show("found", f"Heard over {protocol}", switch)

    def silent(self, note):
        self._show("silent", note, "Your switch")

    def _show(self, state, note, switch):
        self._stop_count()
        self._state, self._note, self._switch = state, note, switch
        self.paint(arriving=True)

    def _count(self):
        """Say how long is left. The scan itself keeps the time."""
        self._note = f"{self._left} s left" if self._left else "Finishing"
        self.itemconfigure("note", text=self._note)
        if self._left:
            self._left -= 1
            self._stop_count = self.later(1000, self._count)

    def paint(self, arriving=False):
        self._stop_move()
        self.clear()
        width, px = self.winfo_width(), self.px
        if width <= 1:
            return
        box, top, found = px(52), px(4), self._state == "found"
        middle, right = top + box / 2, width - box
        edge = theme.NAV_ACTIVE if found else theme.RAISED
        for x, name, lit in ((0, "laptop", self._state != "silent"), (right, "switch", found)):
            Pill(self, x, top, box, box, px(14), edge if lit else theme.RAISED)
            Icon(self, name, x + box / 2, middle, px(27), theme.ACCENT if lit else theme.FG_HINT)
        below, plain = top + box + px(8), theme.tk_font(13)
        self.create_text(0, below, anchor="nw", text="This computer", fill=theme.FG_MUTED, font=plain)
        self.create_text(width, below, anchor="ne", text=self._switch, font=plain, width=width // 2,
                         fill=theme.FG if found else theme.FG_DIM)
        self.create_text(width / 2, middle - px(18), text=self._note, font=plain, tags="note",
                         fill=theme.ERROR if self._state == "silent" else theme.FG_DIM)
        self._cable(box + px(12), right - px(12), middle, arriving)

    def _cable(self, start, end, y, arriving):
        px, thick = self.px, self.px(2)

        def line(x0, x1, colour):
            return self.create_rectangle(x0, y - thick / 2, x1, y + thick / 2, fill=colour, outline="")

        if self._state == "found":
            line(start, end, theme.DIVIDER)
            lit = line(start, end, theme.ACCENT)
            if arriving:  # From the switch, like the announcement itself.
                self._stop_move = motion.animate(self, 420, lambda t: self.coords(
                    lit, end - (end - start) * t, y - thick / 2, end, y + thick / 2))
        elif self._state == "listening":
            line(start, end, theme.DIVIDER if motion.moving() else theme.ACCENT)
            if motion.moving() and self.winfo_viewable():
                self._pulse(start, end, y)
            else:
                self._stop_move = self.later(500, self.paint)  # Look again soon.
        else:
            gap, centre = px(16), (start + end) / 2
            colour = theme.ERROR if self._state == "silent" else theme.DIVIDER
            line(start, centre - gap, theme.DIVIDER)
            line(centre + gap, end, theme.DIVIDER)
            if self._state == "silent":
                for lean in (1, -1):
                    self.create_line(centre - px(5), y - px(5) * lean, centre + px(5), y + px(5) * lean,
                                     fill=colour, width=px(2), capstyle="round")
            else:
                for x in (-px(8), 0, px(8)):
                    Pill(self, centre + x - thick / 2, y - thick / 2, thick, thick, thick / 2, theme.FG_HINT)

    def _pulse(self, start, end, y):
        tail, size = self.px(64), self.px(15)
        pulses = [(self.picture(end, y, comet(tail, self.px(2), theme.ACCENT, leftwards=True), anchor="w"),
                   self.picture(end, y, glow(size, theme.ACCENT))) for _ in range(_PULSES)]
        reach = end - start - tail

        def step(t):
            for number, (light, head) in enumerate(pulses):
                at = (t + number / _PULSES) % 1
                x = start + reach * (1 - at)
                # A pulse only shows between the two ends of the cable.
                state = "normal" if 0.02 < at < 0.98 else "hidden"
                for item in (light, head):
                    self.coords(item, x, y)
                    self.itemconfigure(item, state=state)
        self._stop_move = motion.animate(self, 2600, step, self.paint, lambda t: t, motion.SLOW_FRAME)
