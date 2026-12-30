"""Buttons, fields, tables and messages shared by every page, so that they look and behave alike."""

import tkinter as tk
from tkinter import font, ttk
import ipaddress
import re
import sys

import customtkinter as ctk
from gui import motion, native, theme
from gui.draw import Drawn, Pill, arrow, comet, glow


HAND = "pointinghand" if sys.platform == "darwin" else "hand2"
# At compact density, CustomTkinter rounds a whole number down, which would leave no line at all.
_THIN, _FOCUS = 1.0, 2.0


def redraw_when_shown(root):
    """Redraw anything that is hidden and then shown again.

    Tk 8.6 on macOS, which the packaged app uses, can leave it blank until the window is resized.
    """
    if sys.platform != "darwin" or tk.TkVersion >= 9:
        return
    call, waiting = root.tk.call, []

    def shown(event):
        if not waiting:
            root.after_idle(redraw)
        waiting.append(str(event.widget))

    def redraw():
        # Ask Tk itself for the children: CustomTkinter leaves its own drawing areas out.
        paths, done = waiting[:], set()
        waiting.clear()
        while paths:
            path = paths.pop()
            if path in done or not call("winfo", "exists", path):
                continue
            done.add(path)
            if call("winfo", "viewable", path):
                call("event", "generate", path, "<Expose>", "-width", call("winfo", "width", path),
                     "-height", call("winfo", "height", path))
                paths.extend(root.tk.splitlist(call("winfo", "children", path)))

    root.bind_all("<Map>", shown, add="+")


def release_hidden_focus(root):
    """Take the keyboard from anything that is hidden. Return in a hidden box would still start its scan."""
    def hidden(event):
        path, focus = str(event.widget), str(root.tk.call("focus", "-lastfor", root))
        if focus == path or focus.startswith(path + "."):
            root.focus_set()

    root.bind_all("<Unmap>", hidden, add="+")


# ── Text ──────────────────────────────────────────────────────────────────────

def description(parent, text):
    """Introduction that wraps to the width of the page."""
    label = tk.Label(parent, text=text, bg=theme.BG, fg=theme.FG_DIM, font=theme.tk_font(13),
                     wraplength=600, justify="left", anchor="w", padx=0, borderwidth=0)
    label.pack(fill="x", padx=theme.px(theme.EDGE), pady=(theme.px(2), theme.px(16)))
    parent.bind("<Configure>",
                lambda e: label.configure(wraplength=max(100, e.width - 2 * theme.px(theme.EDGE))),
                add="+")
    return label


def heading(parent, text, **pack):
    label = ctk.CTkLabel(parent, text=text, fg_color="transparent", text_color=theme.FG, height=22,
                         font=theme.font(15, "bold"), anchor="w")
    label.pack(fill="x", **pack)
    return label


class Status(ctk.CTkFrame):
    """A message with a coloured dot. Only problems colour the words as well."""

    _GAP = 18

    def __init__(self, parent, text):
        super().__init__(parent, fg_color="transparent", corner_radius=0)
        self._colour = theme.FG_DIM
        self._light = Drawn(self, self._bg_color, 8, 8)
        self._light.paint = self._paint_light
        self._light.pack(side="left", anchor="n", padx=(1, self._GAP - 9), pady=(8, 0))
        self._words = ctk.CTkLabel(self, text=text, fg_color="transparent", text_color=theme.FG_MUTED,
                                   font=theme.font(13), anchor="w", justify="left", height=24)
        self._words.pack(side="left", fill="x", expand=True)

    def _paint_light(self):
        self._light.clear()
        size = self._light.px(8)
        Pill(self._light, 0, 0, size - 1, size - 1, size / 2,
             theme.FG_HINT if self._colour == theme.FG_DIM else self._colour)

    def configure(self, require_redraw=False, text_color=None, wraplength=None, **options):
        words = {name: options.pop(name) for name in ("text", "anchor", "justify") if name in options}
        if text_color is not None and text_color != self._colour:
            self._colour = text_color
            words["text_color"] = text_color if text_color in (theme.ERROR, theme.WARNING) else theme.FG_MUTED
            self._paint_light()
        if wraplength is not None:
            words["wraplength"] = max(80, wraplength - self._GAP)
        if words:
            self._words.configure(**words)
        if options or require_redraw:
            super().configure(require_redraw, **options)

    def cget(self, name):
        if name == "text_color":
            return self._colour
        return self._words.cget(name) if name in ("text", "anchor", "justify") else super().cget(name)


def status_label(parent, text):
    return Status(parent, text)


def toolbar_status(toolbar, text):
    """
    Status text beside a page's buttons. Call it after packing them, so that a long
    message wraps in the room they leave instead of pushing them off the window.
    """
    label = status_label(toolbar, text)
    label.pack(side="left", fill="x", expand=True, padx=(0, 12))
    # Bind the frame itself, which has the full width for the text.
    tk.Frame.bind(label, "<Configure>", lambda event: label.configure(
        wraplength=max(100, event.width / label._get_widget_scaling() - 4)), add="+")
    return label


# ── Buttons and fields ────────────────────────────────────────────────────────

def set_pointer(widget, shape):
    """Change the pointer over a control.

    Set on the control's own frame, Tk would ask for the size it started with, and the page would jump.
    """
    for part in tk.Misc.winfo_children(widget):
        if isinstance(part, (tk.Canvas, tk.Label)):
            part.configure(cursor=shape)


class Button(ctk.CTkButton):
    """A button whose colour changes smoothly, and which also works from the keyboard."""

    def __init__(self, parent, **options):
        self._shown, self._stop_fade = theme.BG, lambda: None
        super().__init__(parent, **options)
        tk.Frame.configure(self, takefocus=True)
        for key in ("<Return>", "<space>"):  # CTk buttons ignore the keyboard.
            tk.Frame.bind(self, key, self._from_keyboard)
        tk.Frame.bind(self, "<FocusIn>", lambda event: self.configure(border_width=_FOCUS, border_color=theme.FG))
        tk.Frame.bind(self, "<FocusOut>", lambda event: self.configure(border_width=0))

    def _from_keyboard(self, _event):
        self.invoke()
        return "break"  # A dialog's own Return key would otherwise act as well.

    def _paint(self, colour):
        self._shown = colour
        # Not itemconfigure: on Windows the corners are letters, and only itemconfig knows they have no outline.
        self._canvas.itemconfig("inner_parts", outline=colour, fill=colour)
        for part in (self._text_label, self._image_label):
            if part is not None:
                part.configure(bg=colour)

    def _fade(self):
        self._stop_fade()
        start, end = self._shown, self._resting()
        if start != end:  # Going from the edge of a button to its text counts as leaving and coming back.
            self._stop_fade = motion.animate(self, 140, lambda t: self._paint(motion.mix(start, end, t)))

    def _resting(self):
        plain = self._bg_color if self._fg_color == "transparent" else self._fg_color
        if self._state == "disabled":
            return plain if self._fg_color == "transparent" else motion.mix(self._bg_color, theme.RAISED, 0.6)
        return self._hover_color if self._mouse_inside and self._hover else plain

    def _draw(self, no_color_updates=False):
        super()._draw(no_color_updates)
        if not no_color_updates:
            self._stop_fade()
            self._paint(self._resting())
            self._set_cursor()  # Drawing can add the text, which is a part of its own.

    def _set_cursor(self):
        set_pointer(self, "" if self._state == "disabled" else HAND)

    def _on_enter(self, event=None):
        self._mouse_inside = True
        self._fade()

    def _on_leave(self, event=None):
        self._mouse_inside = False
        self._fade()

    def _on_release(self, event=None):
        if self._mouse_inside and self._state != "disabled":
            self._paint(motion.mix(self._shown, theme.BG, 0.3))  # A short dip, then back.
            self._fade()
            self.invoke()


def primary_button(parent, text, command, **overrides):
    """The page's main action."""
    options = dict(fg_color=theme.ACCENT, text_color=theme.BG, hover_color=theme.ACCENT_HOVER,
                   text_color_disabled=theme.FG_HINT, font=theme.font(13, "bold"),
                   corner_radius=9, border_width=0, width=96, height=36)
    return Button(parent, text=text, command=command, **{**options, **overrides})


def secondary_button(parent, text, command, **overrides):
    """Quieter button for copying, exporting and the like."""
    options = dict(fg_color=theme.RAISED, text_color=theme.FG, hover_color=theme.PANEL_HOVER,
                   text_color_disabled=theme.FG_HINT, font=theme.font(13),
                   corner_radius=9, border_width=0, width=76, height=36)
    return Button(parent, text=text, command=command, **{**options, **overrides})


def open_over(window, parent, width, height):
    """Open a window in the middle of another. CustomTkinter scales its size, but not its place.

    At launch the main window has not grown to its size yet, so go by the size it was given.
    """
    room = parent._current_width, parent._current_height
    parent.update_idletasks()
    x, y = parent.winfo_x(), parent.winfo_y()
    if not parent.winfo_viewable():  # Windows shows the main window last. This is where it will open.
        x, y = map(int, re.findall(r"[+-](-?\d+)", parent.geometry()))
    scale = window._get_window_scaling()
    x, y = (start + max(0, round((outer - inner) * scale)) // 2
            for start, outer, inner in zip((x, y), room, (width, height)))
    window.geometry(f"{width}x{height}+{x}+{y}")
    native.show_icon(window)


def shorten(text, face, room):
    """Cut text to fit in a number of real pixels."""
    measure = font.Font(font=face).measure
    if measure(text) <= room:
        return text
    while text and measure(text + "…") > room:
        text = text[:-1]
    return text.rstrip() + "…"


def card(parent, **overrides):
    return ctk.CTkFrame(parent, **{**dict(fg_color=theme.PANEL, corner_radius=12), **overrides})


BAR = 14  # Width that a scroll bar takes from a scroll area


def scroll_area(parent):
    """A frame that scrolls. Its bar only shows when there is something to scroll."""
    area = ctk.CTkScrollableFrame(parent, fg_color="transparent", corner_radius=0)
    # CustomTkinter's own bar always shows, and lays out the whole window again when it is redrawn.
    area._scrollbar.grid_forget()
    canvas = area._parent_canvas
    bar = ScrollBar(area._parent_frame, canvas.yview, background=theme.BG)
    bar.grid(row=1, column=1, sticky="ns", padx=(BAR - 10, 0))
    canvas.configure(yscrollcommand=bar.set)
    return area


def wrap_to(label, frame, margin):
    """Wrap a label to its frame's width, less a margin."""
    def fit(event):
        width = max(60, round(event.width / theme._scale()) - margin)
        if label.cget("wraplength") != width:
            label.configure(wraplength=width)
    tk.Frame.bind(frame, "<Configure>", fit, add="+")


def copies(box, root, read, plain=theme.PANEL):
    """Let a press on a card copy what it shows. read returns nothing while there is no value."""
    def light(near):
        near = bool(near and read())
        colour = theme.RAISED if near else plain
        if box.cget("fg_color") != colour:
            box.configure(fg_color=colour)
            for part in (box, *box.winfo_children()):
                set_pointer(part, HAND if near else "")

    def press(_event):
        if read():
            copy_to_clipboard(root, read(), f"Copied {read()}" if len(read()) < 40 else "Copied to clipboard")

    # Tk tells the box itself once, whatever is on it. Its parts would each report the pointer crossing them.
    tk.Misc.bind(box, "<Enter>", lambda event: light(True), add="+")
    tk.Misc.bind(box, "<Leave>", lambda event: light(False), add="+")
    for part in (box, *box.winfo_children()):
        part.bind("<ButtonRelease-1>", press, add="+")


class _Entry(ctk.CTkEntry):
    def _create_grid(self):
        super()._create_grid()
        # Rounding can draw the box a little short, and then the text would cover its lower edge.
        self._entry.grid_configure(pady=self._apply_widget_scaling(5))


def entry(parent, **overrides):
    """A text box whose edge lights up while it has the keyboard."""
    box = _Entry(parent, **{**dict(
        fg_color=theme.PANEL, text_color=theme.FG, border_color=theme.DIVIDER, border_width=_THIN,
        placeholder_text_color=theme.FG_HINT, corner_radius=8, height=36, font=theme.font(13)), **overrides})
    if box._bg_color == theme.PANEL:  # On a card, a field is darker than what surrounds it.
        box.configure(fg_color=theme.BG)
    box._canvas.bind("<Button-1>", lambda event: box.focus_set())  # Its edge is part of the box.
    box.bind("<FocusIn>", lambda event: box.configure(border_color=theme.ACCENT), add="+")
    box.bind("<FocusOut>", lambda event: box.configure(border_color=theme.DIVIDER), add="+")
    return box


class _Menu(ctk.CTkOptionMenu):
    """A menu with the same thin arrow as the rest of PiNT."""

    def _draw(self, no_color_updates=False):
        super()._draw(no_color_updates)
        self._canvas.delete("arrow")
        self._canvas.itemconfigure("dropdown_arrow", state="hidden")
        width, height = map(self._apply_widget_scaling, (self._current_width, self._current_height))
        self._arrow = arrow(self._canvas, width - height / 2, height / 2,
                            self._apply_widget_scaling(18),
                            theme.FG_HINT if self._state == "disabled" else theme.FG_DIM, tags="arrow")


def option_menu(parent, values, **overrides):
    menu = _Menu(parent, values=list(values), **{**dict(
        fg_color=theme.RAISED, text_color=theme.FG, button_color=theme.RAISED,
        button_hover_color=theme.PANEL_HOVER, text_color_disabled=theme.FG_HINT,
        dropdown_fg_color=theme.RAISED, dropdown_text_color=theme.FG, dropdown_hover_color=theme.SELECT,
        corner_radius=8, height=36, font=theme.font(13), dropdown_font=theme.font(13)), **overrides})
    tk.Frame.configure(menu, takefocus=True)
    for key in ("<space>", "<Down>"):
        tk.Frame.bind(menu, key, menu._clicked)
    tk.Frame.bind(menu, "<FocusIn>", lambda event: menu.configure(button_color=theme.SELECT))
    tk.Frame.bind(menu, "<FocusOut>", lambda event: menu.configure(button_color=theme.RAISED))
    return menu


class Switch(Drawn):
    """An on and off switch. Its knob slides across."""

    def __init__(self, parent, variable, command, background=theme.PANEL):
        super().__init__(parent, background, 46, 28, takefocus=1, cursor=HAND)
        self._variable, self._command, self._stop = variable, command, lambda: None
        self._place = float(variable.get())
        for key in ("<ButtonRelease-1>", "<space>", "<Return>"):
            self.bind(key, lambda event: self._turn())
        for key in ("<FocusIn>", "<FocusOut>"):
            self.bind(key, lambda event: self.paint())

    def paint(self):
        px, width, height = self.px, self.winfo_width(), self.winfo_height()
        self.clear()
        if self.focus_get() is self:
            Pill(self, 0, 0, width, height, height / 2, theme.FG)
        edge = px(2)
        self._track = Pill(self, edge, edge, width - 2 * edge, height - 2 * edge, height / 2 - edge, theme.DIVIDER)
        self._knob = Pill(self, 0, px(5), height - 2 * px(5), height - 2 * px(5), height / 2 - px(5), theme.FG)
        self._slide(self._place)

    def _slide(self, place):
        self._place, gap, size = place, self.px(5), self.winfo_height() - 2 * self.px(5)
        self._knob.place(gap + (self.winfo_width() - 2 * gap - size) * place, gap)
        self._knob.tint(motion.mix(theme.FG_DIM, theme.BG, place))
        self._track.tint(motion.mix(theme.DIVIDER, theme.ACCENT, place))

    def _turn(self):
        self._variable.set(not self._variable.get())
        start, end = self._place, float(self._variable.get())
        self._stop()
        self._command()
        self._stop = motion.animate(self, 180, lambda t: self._slide(start + (end - start) * t))


def slider(parent, variable, low, high, command, **overrides):
    """Choose a whole number. The arrow keys work as well."""
    bar = ctk.CTkSlider(parent, from_=low, to=high, number_of_steps=high - low, variable=variable,
                        command=lambda value: command(), **{**dict(
                            fg_color=theme.DIVIDER, progress_color=theme.ACCENT, button_color=theme.FG,
                            button_hover_color=theme.ACCENT_HOVER, height=18, border_width=7, width=220), **overrides})
    tk.Frame.configure(bar, takefocus=True)

    def move(by):
        variable.set(max(low, min(high, variable.get() + by)))
        command()
    for key, by in (("<Left>", -1), ("<Down>", -1), ("<Right>", 1), ("<Up>", 1)):
        tk.Frame.bind(bar, key, lambda event, by=by: move(by))
    tk.Frame.bind(bar, "<FocusIn>", lambda event: bar.configure(button_color=theme.ACCENT_HOVER))
    tk.Frame.bind(bar, "<FocusOut>", lambda event: bar.configure(button_color=theme.FG))
    return bar


def field(parent, title, control, expand=False, **options):
    """Put a control under its name, in a row of others. Returns the control."""
    box = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
    box.pack(side="left", fill="x", expand=expand, padx=(0, 12))
    ctk.CTkLabel(box, text=title, fg_color="transparent", text_color=theme.FG_DIM, height=18,
                 font=theme.font(12), anchor="w").pack(fill="x", pady=(0, 5))
    made = control(box, **options)
    made.pack(fill="x")
    return made


class Tabs(ctk.CTkFrame):
    """Names of the views on a page, above the page's line. The light under them glides to the open one."""

    def __init__(self, parent, titles, command, maximum=None):
        super().__init__(parent, fg_color="transparent", corner_radius=0)
        self._chosen, self._stop, self._lit = None, lambda: None, (0, 0)
        self.row = ctk.CTkFrame(self, fg_color="transparent", corner_radius=0)  # More can go on the right.
        self.row.pack(fill="x")
        self.line = SignalLine(self, maximum)
        self.line.pack(fill="x")
        self._buttons = {
            key: Button(self.row, text=title, command=lambda key=key: command(key), width=0, height=32,
                        corner_radius=8, border_width=0, border_spacing=6, font=theme.font(13),
                        fg_color="transparent", hover_color=theme.PANEL, text_color=theme.FG_DIM,
                        text_color_disabled=theme.FG_HINT)
            for key, title in titles.items()}
        for key, button in self._buttons.items():
            button.pack(side="left", padx=(0, 6), pady=(0, 4))
            # Follow the open one when it is first placed, or when the display scaling changes.
            tk.Frame.bind(button, "<Configure>", lambda event, key=key: (
                self._underline(glide=False) if key == self._chosen else None), add="+")

    def __getitem__(self, key):
        return self._buttons[key]

    def items(self):
        return self._buttons.items()

    def select(self, key):
        if key != self._chosen:
            for name, button in self._buttons.items():
                # The open one stays lit while a test locks them, because the line then shows progress instead.
                button.configure(text_color=theme.ACCENT if name == key else theme.FG_DIM,
                                 text_color_disabled=theme.ACCENT if name == key else theme.FG_HINT)
            first, self._chosen = self._chosen is None, key
            self._underline(glide=not first)

    def _underline(self, glide=True):
        button = self._buttons[self._chosen]
        if button.winfo_width() <= 1:
            return
        start, end = self._lit, (button.winfo_x(), button.winfo_width())

        def step(t):
            self._lit = tuple(round(a + (b - a) * t) for a, b in zip(start, end))
            self.line.mark(*self._lit)
        self._stop()
        if glide:
            self._stop = motion.animate(self, 220, step)
        else:
            step(1)


# ── Progress ──────────────────────────────────────────────────────────────────

class SignalLine(Drawn):
    """The thin line across a page. A light travels along it while PiNT is busy."""

    def __init__(self, parent, maximum=None, background=theme.BG):
        super().__init__(parent, background, height=7)
        self._maximum, self._value, self._filled = maximum, 0, 0.0
        self._stop_move, self._busy, self._calm, self._mark = lambda: None, False, False, None

    # The same calls as a ttk progress bar.
    def start(self, _interval=None, calm=False):
        """Travel until stopped. Calm is slower, for something that runs for minutes."""
        if not self._busy:
            self._busy, self._calm = True, calm
            self.paint()

    def stop(self):
        if self._busy:
            self._busy = False
            self._finish()

    def __setitem__(self, name, value):
        if name != "value":
            super().__setitem__(name, value)
            return
        self._stop_move()
        start, self._value = self._filled, value
        end = max(0.0, min(1.0, value / self._maximum))
        if end < start:  # A new run starts from nothing.
            start = end
        if start == end == 0:
            self._fill(0)
            return
        self._stop_move = motion.animate(
            self, 260, lambda t: self._fill(start + (end - start) * t), self._finish if end == 1 else None)

    def __getitem__(self, name):
        return self._value if name == "value" else super().__getitem__(name)

    def mark(self, x, width):
        """Light one part of the line, under the name of the open view."""
        self._mark = x, x + width
        self._light("mark", *self._mark)

    def _light(self, name, start, end):
        self.delete(name)
        # The mark would look like progress.
        if end > start and not (name == "mark" and self._filled):
            middle, half = self.winfo_height() // 2, self.px(2) / 2
            self.create_rectangle(start, middle - half, end, middle + half, fill=theme.ACCENT, outline="", tags=name)

    def _hairline(self, colour=theme.DIVIDER):
        self._stop_move()
        self.clear()
        middle, half = self.winfo_height() // 2, self.px(1) / 2
        line = self.create_rectangle(0, middle - half, self.winfo_width(), middle + half, fill=colour, outline="")
        self._light("mark", *self._mark or (0, 0))
        return line

    def _fill(self, share):
        self._filled = share
        self._light("fill", 0, self.winfo_width() * share)
        self._light("mark", *self._mark or (0, 0))

    def _finish(self):
        """Light the whole line, then let it fade."""
        self._filled = 0.0
        line = self._hairline(theme.ACCENT)
        self._stop_move = motion.animate(self, 700, lambda t: self.itemconfigure(
            line, fill=motion.mix(theme.ACCENT, theme.DIVIDER, t)), curve=motion.glide)

    def paint(self):
        # With movement off, the whole line stays lit while PiNT is busy.
        self._hairline(theme.ACCENT if self._busy and not motion.moving() else theme.DIVIDER)
        if self._busy:
            self._travel()
        elif self._maximum and self._filled:
            self._fill(self._filled)

    def _travel(self):
        if not (motion.moving() and self.winfo_viewable()):
            self._stop_move = self.later(500, self.paint)  # Look again soon.
            return
        tail, middle, width = self.px(190), self.winfo_height() // 2, self.winfo_width()
        light = self.picture(-tail, middle, comet(tail, self.px(2), theme.ACCENT), anchor="e")
        head = self.picture(-tail, middle, glow(self.px(15), theme.ACCENT))

        def step(t):
            x = round(t * (width + tail))
            self.coords(light, x, middle)
            self.coords(head, x - self.px(2), middle)
        # Something that runs for hours sends a slower light now and then, to spare the battery.
        duration, rest, every = (2400, 7000, motion.SLOW_FRAME) if self._calm else (1500, 60, motion.FRAME)

        def wait():
            self._stop_move = self.later(rest, self.paint)
        self._stop_move = motion.animate(self, duration, step, wait, motion.glide, every)


def scan_progressbar(parent, mode="indeterminate", maximum=None, **pack):
    """The line across a page that shows progress, already packed."""
    line = SignalLine(parent, maximum if mode == "determinate" else None)
    line.pack(**pack)
    return line


# ── Tables ────────────────────────────────────────────────────────────────────

class ScrollBar(Drawn):
    """Thin and without arrows. The handle only shows when there is something to scroll."""

    def __init__(self, parent, command, across=False, background=theme.PANEL):
        super().__init__(parent, background, 10, 10)
        self._command, self._across = command, across
        self._first, self._last, self._held, self._near = 0.0, 1.0, None, False
        self.bind("<Button-1>", self._press)
        self.bind("<B1-Motion>", self._drag)
        self.bind("<ButtonRelease-1>", self._release)
        self.bind("<Enter>", lambda event: self._light(True))
        self.bind("<Leave>", lambda event: self._light(False))

    def set(self, first, last):
        ends = float(first), float(last)
        if ends != (self._first, self._last):
            self._first, self._last = ends
            self.paint()

    def _handle(self):
        """Use the same pixels for drawing, grabbing and dragging, even on long lists."""
        length = max(1, self.winfo_width() if self._across else self.winfo_height())
        visible = self._last - self._first
        # Keep some travel on short tracks even when the usual minimum would fill them.
        minimum = min(self.px(28), max(1, length // 2))
        size = max(minimum, visible * length)
        travel = length - size
        start = self._first * travel / (1 - visible) if travel else 0
        return start, size, travel

    def paint(self):
        self.clear()
        if self._first <= 0 and self._last >= 1:
            self._held = None
            return
        start, size, _ = self._handle()
        thick, gap = min(size, self.px(5)), self.px(2)
        width, height = (size, thick) if self._across else (thick, size)
        x, y = (start, gap) if self._across else (gap, start)
        Pill(self, x, y, width, height, thick / 2,
             theme.FG_HINT if self._near or self._held is not None else theme.DIVIDER)

    def _light(self, near):
        self._near = near
        self.paint()

    def _at(self, event):
        return event.x if self._across else event.y

    def _press(self, event):
        self._held = None
        start, size, travel = self._handle()
        if not travel:
            return
        at = self._at(event)
        if start <= at <= start + size:
            self._held = at - start
        else:
            self._command("scroll", -1 if at < start else 1, "pages")

    def _drag(self, event):
        if self._held is not None:
            _, _, travel = self._handle()
            if travel:
                position = min(1, max(0, (self._at(event) - self._held) / travel))
                self._command("moveto", position * (1 - (self._last - self._first)))

    def _release(self, _event):
        self._held = None
        self.paint()


class TextArea(ctk.CTkTextbox):
    """Text that scrolls, with the same thin bar as everything else."""

    def __init__(self, parent, **options):
        super().__init__(parent, **{**dict(
            fg_color=theme.PANEL, text_color=theme.FG_MUTED, font=theme.font(13), corner_radius=12,
            border_width=0, wrap="word"), **options})
        bar = ScrollBar(self, self.yview)
        bar.grid(row=0, column=1, sticky="ns", padx=(2, 3), pady=(10, 0))
        self._textbox.configure(yscrollcommand=bar.set)

    def _check_if_scrollbars_needed(self, event=None, continue_loop=False):
        """CustomTkinter asks this five times a second to place its own bars, which PiNT never shows."""


class Table(ttk.Treeview):
    """Rows that light up under the pointer, with a message while there are none."""

    def __init__(self, parent, empty, **options):
        super().__init__(parent, **options)
        self._under = ""
        self._empty = tk.Label(self, text=empty, bg=theme.PANEL, fg=theme.FG_HINT, font=theme.tk_font(13))
        self._rule = tk.Frame(self, bg=theme.DIVIDER, height=1)
        self.tag_configure("under", background=theme.RAISED)
        self.bind("<Motion>", lambda event: self._point(self.identify_row(event.y)), add="+")
        self.bind("<Leave>", lambda event: self._point(""), add="+")
        # Tk measures the headings when it next draws, so wait for that.
        self.bind("<Configure>", lambda event: self.after_idle(self._underline), add="+")
        self._tell()

    def _underline(self):
        """Draw a line under the headings, whose height depends on the font."""
        if self.winfo_exists():
            headings = [y for y in range(90) if self.identify_region(4, y) in ("heading", "separator")]
            if headings:
                self._rule.place(x=0, y=headings[-1], relwidth=1)

    def _point(self, row):
        if row == self._under and (not row or self.tag_has("under", row)):
            return  # Every change draws the whole table again.
        if self._under and self._under != row and self.exists(self._under):
            self.tk.call(self._w, "tag", "remove", "under", self._under)
        if row:
            self.tk.call(self._w, "tag", "add", "under", row)
        self._under = row

    def _tell(self):
        if self.get_children():
            self._empty.place_forget()
        elif not self._empty.winfo_manager():
            self._empty.place(relx=0.5, rely=0.5, anchor="center")

    def say(self, text):
        """Change the message shown while the table is empty."""
        self._empty.configure(text=text)

    def insert(self, *args, **options):
        row = super().insert(*args, **options)
        self._empty.place_forget()  # Asking for the rows each time would take seconds in a long table.
        return row

    def delete(self, *rows):
        super().delete(*rows)
        self._tell()


def _sort_key(value):
    """Sort addresses numerically and mixed device names in natural order."""
    text = str(value).strip()
    try:
        address = ipaddress.ip_address(text)
        return (0, address.version, int(address))
    except ValueError:
        pass
    # Tagged pieces avoid comparing str with int for mixed text/numeric cells.
    return (1, tuple((0, int(part)) if part.isdecimal() else (1, part.casefold())
                     for part in re.split(r"(\d+)", text) if part))


def reapply_sort(tree):
    order = getattr(tree, "_sort_order", None)
    if isinstance(order, tuple):
        _sort_rows(tree, *order)


def _sort_rows(tree, column, descending):
    rows = sorted(tree.get_children(""),
                  key=lambda item: _sort_key(tree.set(item, column)),
                  reverse=descending)
    tree.set_children("", *rows)


def _sort_tree(tree, column, descending=False):
    tree._sort_order = column, descending
    _sort_rows(tree, column, descending)
    for key in tree["columns"]:
        title = tree.heading(key, "text").removesuffix("  ↑").removesuffix("  ↓")
        tree.heading(key, text=title + ("  ↓" if descending else "  ↑") if key == column else title,
                     command=lambda c=key, reverse=(not descending if key == column else False):
                         _sort_tree(tree, c, reverse))


def results_tree(parent, columns, empty="Nothing to show yet"):
    """
    Sortable results with both scrollbars, inside their own card.

    columns: list of (key, heading, width) tuples.

    Returns (tree, frame). The caller is responsible for packing `frame`
    so the layout (padding, expand=True, etc.) stays in the tab where you
    can see it. Pack buttons under it with side="bottom" and before=frame,
    so a short window shrinks the table instead of hiding them.
    """
    frame = card(parent)
    theme.apply_treeview_style(ttk.Style())
    tree = Table(frame, empty, columns=[key for key, _, _ in columns], show="headings",
                 style="PiNT.Treeview", selectmode="browse")
    for key, title, width in columns:
        tree.heading(key, text=title, anchor="w", command=lambda c=key: _sort_tree(tree, c))
        scaled_width = theme.px(width)
        tree.column(key, width=scaled_width, minwidth=min(scaled_width, 130), anchor="w")

    down = ScrollBar(frame, tree.yview)
    across = ScrollBar(frame, tree.xview, across=True)
    tree.configure(yscrollcommand=down.set, xscrollcommand=across.set)
    frame.grid_rowconfigure(0, weight=1)
    frame.grid_columnconfigure(0, weight=1)
    tree.grid(row=0, column=0, sticky="nsew", padx=(theme.px(10), 0), pady=(theme.px(8), 0))
    down.grid(row=0, column=1, sticky="ns", padx=(2, 3), pady=(10, 0))
    across.grid(row=1, column=0, sticky="ew", padx=(10, 0), pady=(1, 3))
    return tree, frame


# ── Messages ──────────────────────────────────────────────────────────────────

class _Toast(ctk.CTkFrame):
    """A short message that rises from the bottom of the window, then leaves."""

    def __init__(self, root):
        super().__init__(root, fg_color=theme.RAISED, bg_color=theme.BG, corner_radius=10,
                         border_width=_THIN, border_color=theme.DIVIDER)
        self._words = ctk.CTkLabel(self, text="", text_color=theme.FG, font=theme.font(13), height=22)
        self._words.pack(padx=18, pady=9)
        self._stop, self._timer = lambda: None, None

    def show(self, text):
        self._words.configure(text=text)
        self.lift()
        self._slide(64, -26)
        if self._timer:
            self.after_cancel(self._timer)
        self._timer = self.after(2000, self._leave)

    def _slide(self, start, end, done=None):
        self._stop()
        self._stop = motion.animate(self, 240, lambda t: self.place(
            relx=0.5, rely=1, y=round(start + (end - start) * t), anchor="s"), done)

    def _leave(self):
        self._timer = None
        self._slide(-26, 64, self.place_forget)


def toast(root, text):
    if getattr(root, "_pint_toast", None) is None:
        root._pint_toast = _Toast(root)
    root._pint_toast.show(text)


def copy_to_clipboard(root, text, said="Copied to clipboard"):
    root.clipboard_clear()
    root.clipboard_append(text)
    toast(root, said)
