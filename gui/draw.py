"""Shapes, icons and glows for the parts of PiNT that are drawn by hand.

macOS smooths lines on a canvas and draws them at full Retina sharpness, but shows pictures at
half of it. Windows does the opposite: canvas curves have jagged edges, and pictures are drawn at
the display's real size. So each shape is drawn as lines on macOS and as a picture elsewhere.
"""

from functools import lru_cache
from math import cos, pi, sin
import sys
import tkinter as tk

from customtkinter.windows.widgets.scaling import CTkScalingBaseClass

from gui import theme

_LINES = sys.platform == "darwin"
_SMOOTH = 4       # Pictures are drawn this many times larger, then reduced.
_STROKE = 1.7     # Line width on the 24 by 24 grid that every icon uses.

# Each part is a kind, then its numbers. Arcs give a centre, radius, start angle and extent.
_ICONS = {
    "port": (("box", 3, 4, 21, 20, 3), ("line", 7, 15.5, 7, 10.5, 9.5, 10.5, 9.5, 8, 14.5, 8, 14.5, 10.5,
                                          17, 10.5, 17, 15.5, 7, 15.5)),
    "mdns": (("dot", 12, 12, 1.8), ("arc", 12, 12, 5, 130, 100), ("arc", 12, 12, 5, -50, 100),
             ("arc", 12, 12, 9, 130, 100), ("arc", 12, 12, 9, -50, 100)),
    "arp": (("ring", 12, 5.5, 2.6), ("ring", 5.5, 18.5, 2.6), ("ring", 18.5, 18.5, 2.6),
            ("line", 12, 8.1, 12, 12), ("line", 5.5, 15.9, 5.5, 12, 18.5, 12, 18.5, 15.9)),
    "ip": (("box", 3, 5, 21, 19, 3), ("ring", 8.3, 10.6, 2), ("line", 5.9, 15.4, 10.7, 15.4),
           ("line", 14, 10, 17.8, 10), ("line", 14, 14.4, 17.8, 14.4)),
    "listener": (("arc", 12, 12, 9, 0, 180), ("box", 3, 12, 7, 20, 1.5), ("box", 17, 12, 21, 20, 1.5)),
    "monitor": (("line", 2.8, 12, 7.4, 12, 10, 5.5, 14, 18.5, 16.6, 12, 21.2, 12),),
    "flow": (("arc", 12, 14, 9, -22, 224), ("line", 12, 14, 16.2, 8.8), ("dot", 12, 14, 1.7)),
    "tap": (("line", 3.8, 10, 3.8, 14), ("line", 7.9, 6.5, 7.9, 17.5), ("line", 12, 3.5, 12, 20.5),
            ("line", 16.1, 7.5, 16.1, 16.5), ("line", 20.2, 10, 20.2, 14)),
    "portscan": (("ring", 10.5, 10.5, 6.8), ("line", 15.5, 15.5, 20.6, 20.6), ("line", 7.8, 10.5, 13.2, 10.5)),
    "snmp": (("box", 3.5, 4, 20.5, 11, 2), ("box", 3.5, 13, 20.5, 20, 2), ("dot", 7.3, 7.5, 1.1),
             ("dot", 7.3, 16.5, 1.1), ("line", 12, 7.5, 17, 7.5), ("line", 12, 16.5, 17, 16.5)),
    "export": (("line", 4, 14.5, 4, 19.5, 20, 19.5, 20, 14.5), ("line", 12, 4, 12, 14.4),
               ("line", 7.8, 10.4, 12, 14.6, 16.2, 10.4)),
    "settings": (("line", 3.5, 7.5, 6.6, 7.5), ("ring", 9, 7.5, 2.4), ("line", 11.4, 7.5, 20.5, 7.5),
                 ("line", 3.5, 16.5, 12.6, 16.5), ("ring", 15, 16.5, 2.4), ("line", 17.4, 16.5, 20.5, 16.5)),
    "about": (("ring", 12, 12, 9), ("line", 12, 11.2, 12, 16.4), ("dot", 12, 7.7, 1.1)),
    "laptop": (("box", 5, 5, 19, 15, 2), ("line", 2.8, 19, 21.2, 19)),
    "switch": (("box", 2.5, 7, 21.5, 17, 2.5), ("dot", 6.8, 12, 1.1), ("dot", 10.3, 12, 1.1),
               ("dot", 13.7, 12, 1.1), ("dot", 17.2, 12, 1.1)),
    "wifi": (("dot", 12, 18.5, 1.6), ("arc", 12, 18.5, 5, 45, 90), ("arc", 12, 18.5, 9.4, 45, 90),
             ("arc", 12, 18.5, 13.8, 45, 90)),
    "vpn": (("line", 12, 3, 20, 6, 20, 12, 12, 21, 4, 12, 4, 6, 12, 3),),
    "stream": (("ring", 12, 12, 9), ("line", 10, 8.4, 16, 12, 10, 15.6, 10, 8.4)),
    "down": (("line", 7.5, 9.8, 12, 14.3, 16.5, 9.8),),
}


@lru_cache(maxsize=512)
def _icon_picture(name, size, colour):
    from PIL import Image, ImageDraw, ImageTk

    unit = size * _SMOOTH / 24
    image = Image.new("RGBA", (size * _SMOOTH,) * 2, colour + "00")
    pen, wide = ImageDraw.Draw(image), max(1, round(_STROKE * unit))
    for kind, *numbers in _ICONS[name]:
        at = [value * unit for value in numbers]
        if kind == "line":
            pen.line(at, fill=colour, width=wide, joint="curve")
            for x, y in (at[:2], at[-2:]):  # Round ends, like the canvas version.
                pen.ellipse((x - wide / 2, y - wide / 2, x + wide / 2, y + wide / 2), fill=colour)
        elif kind == "box":
            half = wide / 2
            pen.rounded_rectangle((at[0] - half, at[1] - half, at[2] + half, at[3] + half),
                                  at[4] + half, outline=colour, width=wide)
        else:
            x, y, radius = at[:3]
            reach = radius if kind == "dot" else radius + wide / 2
            box = (x - reach, y - reach, x + reach, y + reach)
            if kind == "dot":
                pen.ellipse(box, fill=colour)
            elif kind == "ring":
                pen.ellipse(box, outline=colour, width=wide)
            else:  # PIL measures angles clockwise.
                start, extent = numbers[3:]
                pen.arc(box, -start - extent, -start, fill=colour, width=wide)
    return ImageTk.PhotoImage(image.resize((size, size), Image.LANCZOS))


def _disc(canvas, x, y, size, colour):
    """A filled circle. Without its outline, Tk leaves a sliver of the old colour behind when it changes."""
    x, y, across = round(x), round(y), max(1, round(size) - 1)  # Whole pixels keep a small one round.
    return canvas.create_oval(x, y, x + across, y + across, fill=colour, outline=colour)


class Icon:
    """One icon on a canvas. Its colour can change without drawing it again."""

    def __init__(self, canvas, name, x, y, size, colour):
        self._canvas, self._name, self._size, self._parts = canvas, name, size, []
        if not _LINES:
            self._parts = [canvas.picture(x, y, _icon_picture(name, size, colour))]
            return
        unit = size / 24
        left, top, wide = x - size / 2, y - size / 2, _STROKE * unit
        for kind, *numbers in _ICONS[name]:
            if kind == "line":
                at = [value * unit + (top if i % 2 else left) for i, value in enumerate(numbers)]
                part = canvas.create_line(at, fill=colour, width=wide, joinstyle="round", capstyle="round")
            elif kind == "box":
                x0, y0, x1, y1, radius = (value * unit for value in numbers)
                part = canvas.create_polygon(_corners(left + x0, top + y0, left + x1, top + y1, radius),
                                             fill="", outline=colour, width=wide)
            else:
                across, down, radius = (value * unit for value in numbers[:3])
                box = (left + across - radius, top + down - radius, left + across + radius, top + down + radius)
                if kind == "arc":
                    part = canvas.create_arc(box, start=numbers[3], extent=numbers[4], style="arc",
                                             outline=colour, width=wide)
                elif kind == "ring":
                    part = canvas.create_oval(box, outline=colour, width=wide)
                else:
                    part = _disc(canvas, box[0], box[1], radius * 2, colour)
            self._parts.append(part)

    def tint(self, colour):
        for part in self._parts:
            kind = self._canvas.type(part)
            if kind == "image":
                self._canvas.swap(part, _icon_picture(self._name, self._size, colour))
            elif kind == "line":
                self._canvas.itemconfigure(part, fill=colour)
            else:
                self._canvas.itemconfigure(part, outline=colour)
                if self._canvas.itemcget(part, "fill"):
                    self._canvas.itemconfigure(part, fill=colour)


def arrow(canvas, x, y, size, colour, **options):
    """A small arrow pointing down, on a canvas that belongs to CustomTkinter. Keep what it returns."""
    if _LINES:
        unit = size / 24
        points = [value * unit + (y if i % 2 else x) - size / 2 for i, value in enumerate(_ICONS["down"][0][1:])]
        canvas.create_line(points, fill=colour, width=_STROKE * unit, joinstyle="round", capstyle="round", **options)
        return None
    picture = _icon_picture("down", round(size), colour)
    canvas.create_image(x, y, image=picture, **options)
    return picture


_ARC = [(sin(step * pi / 16), cos(step * pi / 16)) for step in range(9)]  # A quarter circle


def _corners(x0, y0, x1, y1, radius):
    """Points around a box with round corners, clockwise from the top left."""
    r = min(radius, (x1 - x0) / 2, (y1 - y0) / 2)
    points = []
    for x, y, turn in ((x1 - r, y0 + r, 0), (x1 - r, y1 - r, 1), (x0 + r, y1 - r, 2), (x0 + r, y0 + r, 3)):
        for across, up in _ARC:
            for _ in range(turn):
                across, up = up, -across
            points += x + across * r, y - up * r
    return points


@lru_cache(maxsize=128)
def _pill_picture(width, height, radius, fill):
    from PIL import Image, ImageDraw, ImageTk

    image = Image.new("RGBA", (width * _SMOOTH, height * _SMOOTH), fill + "00")
    ImageDraw.Draw(image).rounded_rectangle((0, 0, width * _SMOOTH - 1, height * _SMOOTH - 1),
                                            radius * _SMOOTH, fill=fill)
    return ImageTk.PhotoImage(image.resize((width, height), Image.LANCZOS))


class Pill:
    """A filled shape with rounded corners. It can move and change colour. A circle is a round one."""

    def __init__(self, canvas, x, y, width, height, radius, colour):
        self._canvas, self._at, self._size = canvas, (x, y), (round(width), round(height), round(radius))
        self._colour = colour
        self._round = radius * 2 >= max(width, height)
        if not _LINES:
            self.item = canvas.picture(x, y, _pill_picture(*self._size, colour), anchor="nw")
        elif self._round:
            self.item = _disc(canvas, x, y, width, colour)
        else:
            self.item = canvas.create_polygon(_corners(x, y, x + width, y + height, radius),
                                              fill=colour, outline="")

    def tint(self, colour):
        if colour == self._colour:
            return  # Tk would draw it again all the same.
        self._colour = colour
        if not _LINES:
            self._canvas.swap(self.item, _pill_picture(*self._size, colour))
        else:
            self._canvas.itemconfigure(self.item, fill=colour, outline=colour if self._round else "")

    def place(self, x, y):
        self._canvas.move(self.item, x - self._at[0], y - self._at[1])
        self._at = x, y


@lru_cache(maxsize=32)
def comet(length, thickness, colour, leftwards=False):
    """A light that fades out behind it as it travels."""
    from PIL import Image, ImageOps, ImageTk

    red, green, blue = (int(colour[i:i + 2], 16) for i in (1, 3, 5))
    row = Image.new("RGBA", (length, 1))
    for x in range(length):
        along = x / max(1, length - 1)
        white = max(0.0, along - 0.86) / 0.14 * 0.55  # The head is almost white.
        row.putpixel((x, 0), (*(round(part + (255 - part) * white) for part in (red, green, blue)),
                              round(255 * along ** 2.2)))
    if leftwards:
        row = ImageOps.mirror(row)
    return ImageTk.PhotoImage(row.resize((length, thickness), Image.NEAREST))


@lru_cache(maxsize=32)
def glow(size, colour):
    """A soft point of light."""
    from PIL import Image, ImageDraw, ImageFilter, ImageTk

    big = size * 2
    halo = Image.new("L", (big, big), 0)
    ImageDraw.Draw(halo).ellipse((big * 0.28, big * 0.28, big * 0.72, big * 0.72), fill=120)
    halo = halo.filter(ImageFilter.GaussianBlur(big * 0.1))
    ImageDraw.Draw(halo).ellipse((big * 0.39, big * 0.39, big * 0.61, big * 0.61), fill=255)
    light = Image.new("RGBA", (big, big), colour)
    light.putalpha(halo)
    return ImageTk.PhotoImage(light.resize((size, size), Image.LANCZOS))


class Drawn(tk.Canvas, CTkScalingBaseClass):
    """A canvas that paints itself again whenever its size or the display scaling changes."""

    def __init__(self, parent, background=theme.BG, width=1, height=1, **options):
        tk.Canvas.__init__(self, parent, background=background, highlightthickness=0, borderwidth=0, **options)
        CTkScalingBaseClass.__init__(self)
        self._logical, self._painted, self._pictures = (width, height), None, {}
        self._placed = None
        self.configure(width=self.px(width), height=self.px(height))
        self.bind("<Configure>", self._resized)

    def px(self, size):
        return max(1, round(size * self._get_widget_scaling()))

    def _set_scaling(self, *scales):
        CTkScalingBaseClass._set_scaling(self, *scales)
        self.configure(width=self.px(self._logical[0]), height=self.px(self._logical[1]))
        if self._placed:
            manager, options = self._placed
            manager(self, **self._apply_argument_scaling(options))
        self._painted = None
        self.paint()

    # Margins follow the display scaling, as they do for CustomTkinter's own parts.
    def pack(self, **options):
        self._placed = tk.Canvas.pack, options
        tk.Canvas.pack(self, **self._apply_argument_scaling(options))

    def grid(self, **options):
        self._placed = tk.Canvas.grid, options
        tk.Canvas.grid(self, **self._apply_argument_scaling(options))

    def _resized(self, event):
        if self._painted != (event.width, event.height):
            self._painted = event.width, event.height
            self.paint()

    def paint(self):
        """Draw everything for the current size."""

    def later(self, milliseconds, call):
        """Call something after a while. Returns a function that stops it."""
        window = self._root()  # A part that closes would lose its own timer.
        timer = window.after(milliseconds, lambda: self.winfo_exists() and call())
        return lambda: window.after_cancel(timer)

    # Tk forgets a picture as soon as Python does, so the canvas holds on to each one it shows.
    def picture(self, x, y, image, **options):
        item = self.create_image(x, y, image=image, **options)
        self._pictures[item] = image
        return item

    def swap(self, item, image):
        self.itemconfigure(item, image=image)
        self._pictures[item] = image

    def clear(self):
        self.delete("all")
        self._pictures.clear()

    def destroy(self):
        tk.Canvas.destroy(self)
        CTkScalingBaseClass.destroy(self)
