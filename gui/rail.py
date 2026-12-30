"""The sidebar: every page by name, with a highlight that glides to the open one."""

from math import pi, sin

from gui import motion, theme
from gui.draw import Drawn, Icon, Pill
from gui.widgets import HAND
from updater import APP_VERSION

_GROUPS = (
    ("DISCOVER", (("port", "Port ID"), ("mdns", "mDNS / Bonjour"), ("arp", "ARP Scanner"))),
    ("DIAGNOSE", (("ip", "IP & DHCP"), ("monitor", "Monitor"), ("listener", "PiNT Listener"),
                  ("portscan", "Port Scanner"), ("snmp", "SNMP Query"))),
    ("SPEED & AV", (("flow", "PiNT Flow"), ("tap", "PiNT Tap"))),
    ("SESSION", (("export", "Export results"),)),
)
_FOOTER = (("settings", "Settings"), ("about", "About"))
_NAMES = {key: name for _, pages in (*_GROUPS, ("", _FOOTER)) for key, name in pages}
_ROW, _HEADING, _BRAND, _BOTTOM = 38, 32, 88, 38


class Rail(Drawn):
    def __init__(self, parent, open_page):
        super().__init__(parent, theme.SIDEBAR, theme.NAV_W, 1, takefocus=1)
        self._open, self._chosen, self._near = open_page, None, None
        self._tops, self._icons, self._words = {}, {}, {}
        self._running, self._lights = set(), {}
        self._row = 1
        self._stop_glide = self._stop_near = self._stop_lights = lambda: None
        self.bind("<Motion>", lambda event: self._point(self._page_at(event.y)))
        self.bind("<Leave>", lambda event: self._point(None))
        self.bind("<Button-1>", lambda event: self._choose(self._page_at(event.y)))
        self.bind("<FocusIn>", lambda event: self._point(self._chosen))
        self.bind("<FocusOut>", lambda event: self._point(None))
        self.bind("<Up>", lambda event: self._step(-1))
        self.bind("<Down>", lambda event: self._step(1))
        for key in ("<Return>", "<space>"):
            self.bind(key, lambda event: self._choose(self._near))

    # ── For the app ───────────────────────────────────────────────────────────

    def select(self, key):
        self._chosen = key
        if key in self._tops:
            self._colour_rows()
            start, end = self._top, self._tops[key]
            self._stop_glide()
            self._stop_glide = motion.animate(
                self, 260, lambda t: self._highlight(round(start + (end - start) * t)))

    def mark(self, key, running):
        """Show a light beside a tool that keeps working while other pages are open."""
        if running != (key in self._running):
            (self._running.add if running else self._running.discard)(key)
            self._light_up()

    # ── Drawing ───────────────────────────────────────────────────────────────

    def paint(self):
        width, height, px = self.winfo_width(), self.winfo_height(), self.px
        if height <= 1:
            return
        for stop in (self._stop_glide, self._stop_near, self._stop_lights):
            stop()
        self.clear()
        self.create_rectangle(width - px(1), 0, width, height, outline="",
                              fill=motion.mix(theme.SIDEBAR, theme.DIVIDER, 0.6))
        # Rows move closer together in a short window, so every page stays in reach.
        rows = len(_NAMES) * _ROW + len(_GROUPS) * _HEADING + 14
        room = height / px(1000) * 1000
        brand = 50 if room < _BRAND + _BOTTOM + 0.62 * rows else _BRAND
        snug = max(0.55, min(1.0, (room - brand - _BOTTOM) / rows))
        # Fit the actual integer coordinates, including each rounded heading.
        heading = round(px(_HEADING) * snug)
        available = height - px(brand) - px(_BOTTOM) - px(12)
        if len(_NAMES) * px(21) + len(_GROUPS) * heading > available:
            heading = 0
        self._row = max(1, min(round(px(_ROW) * snug),
                               (available - len(_GROUPS) * heading) // len(_NAMES)))

        self.create_text(px(24), px(22 if brand == _BRAND else 8), anchor="nw", text="PiNT",
                         fill=theme.FG, font=theme.tk_font(28, "bold"))
        if brand == _BRAND:
            self.create_text(px(25), px(58), anchor="nw", text="NETWORK TOOLS", fill=theme.ACCENT,
                             font=theme.tk_font(12, "bold"))
        # These two lie under the words, so they are drawn first.
        shape = width - px(24), self._row - px(2), px(9)
        self._near_shape = Pill(self, px(12), 0, *shape, theme.SIDEBAR)
        self._chosen_shape = Pill(self, px(12), 0, *shape, theme.NAV_ACTIVE)
        self._bar = Pill(self, px(12), 0, px(3), px(16), px(1.5), theme.ACCENT)

        y = px(brand)
        for title, pages in _GROUPS:
            if heading:
                self.create_text(px(25), y + heading - px(6), anchor="sw", text=title,
                                 fill=theme.FG_HINT, font=theme.tk_font(12, "bold"))
            y += heading
            for key, name in pages:
                self._draw_row(key, name, y)
                y += self._row
        y = height - px(_BOTTOM) - len(_FOOTER) * self._row
        self.create_rectangle(px(24), y - px(8), width - px(24), y - px(7), fill=theme.DIVIDER, outline="")
        for key, name in _FOOTER:
            self._draw_row(key, name, y)
            y += self._row
        self.create_text(px(25), height - px(14), anchor="sw", text=f"PiNT Desktop  {APP_VERSION}",
                         fill=theme.FG_HINT, font=theme.tk_font(12))
        self._near = None
        self._near_shape.place(px(12), -self._row)
        self._highlight(self._tops.get(self._chosen, -self._row))
        self._colour_rows()
        self._light_up()

    def _draw_row(self, key, name, top):
        middle, px = top + (self._row - self.px(2)) / 2, self.px
        self._tops[key] = top
        self._icons[key] = Icon(self, key, px(37), middle, px(19), theme.FG_DIM)
        self._words[key] = self.create_text(px(58), middle, anchor="w", text=name, font=theme.tk_font(13))

    def _highlight(self, top):
        self._top = top
        self._chosen_shape.place(self.px(12), top)
        self._bar.place(self.px(12), top + (self._row - self.px(2) - self.px(16)) / 2)

    def _colour_rows(self):
        for key, icon in self._icons.items():
            chosen = key == self._chosen
            icon.tint(theme.ACCENT if chosen else theme.FG_DIM)
            self.itemconfigure(self._words[key], fill=(
                theme.FG if chosen or key == self._near else theme.FG_MUTED))

    def _light_up(self):
        if not self._tops:
            return
        self._stop_lights()
        for light in self._lights.values():
            self.delete(light.item)
        size, px = self.px(8), self.px
        self._lights = {key: Pill(
            self, self.winfo_width() - px(34), self._tops[key] + (self._row - px(2) - size) / 2, size, size,
            size / 2, theme.ACCENT) for key in self._running}
        if self._lights:
            self._rest()

    def _rest(self):
        """The lights are steady, and dim for a moment now and then."""
        self._stop_lights = self.later(4000, self._dim)

    def _dim(self):
        def step(t):
            # A few set shades are enough, and cost less to draw.
            colour = motion.mix(theme.ACCENT, theme.SIDEBAR, round(0.65 * sin(pi * t), 1))
            for light in self._lights.values():
                light.tint(colour)
        if motion.moving():
            self._stop_lights = motion.animate(self, 1400, step, self._rest, lambda t: t, motion.SLOW_FRAME)
        else:
            self._rest()

    # ── Pointer and keyboard ──────────────────────────────────────────────────

    def _page_at(self, y):
        return next((key for key, top in self._tops.items() if top <= y < top + self._row), None)

    def _point(self, key):
        if key == self._near or not self._tops:
            return
        appearing, self._near = self._near is None, key
        self.configure(cursor=HAND if key else "")
        self._colour_rows()
        start, end = (theme.SIDEBAR if appearing else theme.PANEL), theme.PANEL if key else theme.SIDEBAR
        if key:
            self._near_shape.place(self.px(12), self._tops[key])
        self._stop_near()
        self._stop_near = motion.animate(self, 140, lambda t: self._near_shape.tint(motion.mix(start, end, t)))

    def _step(self, by):
        keys = list(_NAMES)
        at = keys.index(self._near) if self._near else keys.index(self._chosen)
        self._point(keys[max(0, min(len(keys) - 1, at + by))])

    def _choose(self, key):
        if key:
            self._open(key)
