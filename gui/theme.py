"""Colours, fonts and table styling shared by every page."""

import sys
import tkinter as tk
from tkinter import ttk

import customtkinter as ctk


def _scale() -> float:
    root = tk._default_root
    if root is not None and hasattr(root, "_get_widget_scaling"):
        return root._get_widget_scaling()
    from gui.scale_manager import current_scale
    return current_scale()


def px(size) -> int:
    """Real pixels for a size given at normal scaling, for parts drawn without CustomTkinter."""
    return max(1, round(size * _scale()))


# ── Colours ───────────────────────────────────────────────────────────────────
# The background, accent and text match pinetworktools.com.
BG      = "#0B111C"
SIDEBAR = "#0D1522"
PANEL   = "#121C2A"
RAISED  = "#1A2738"  # Fields, quiet buttons, and rows under the pointer
DIVIDER = "#24344A"
ACCENT  = "#62D6C7"

# Every text colour keeps a contrast of at least 4.4:1 on every background above.
FG       = "#EDF3FA"
FG_MUTED = "#BECBDA"
FG_DIM   = "#93A5BA"
FG_LABEL = FG_DIM
FG_HINT  = "#8193AA"
WARNING  = "#F3BD69"
SUCCESS  = "#5EDB97"  # Greener than the accent, so that "good" never looks like "selected"
ERROR    = "#FF8F98"

# Interaction states
ACCENT_HOVER = "#8BE8DB"
PANEL_HOVER  = "#22334A"
NAV_ACTIVE   = "#12303A"
SELECT       = "#173B45"

NAV_W = 220
EDGE = 28  # Space between a page's contents and the window's edge
if sys.platform == "darwin":
    FONT_FAMILY, MONO_FAMILY = ".AppleSystemUIFont", "Menlo"
elif sys.platform == "win32":
    FONT_FAMILY, MONO_FAMILY = "Segoe UI", "Consolas"
else:
    FONT_FAMILY, MONO_FAMILY = "DejaVu Sans", "DejaVu Sans Mono"


# ── Fonts ─────────────────────────────────────────────────────────────────────

def _face(size, weight, mono) -> tuple:
    """Return the family and weight. Large headings on Windows look heavy in bold, so use semibold."""
    bold = weight == "bold"
    if mono:
        return MONO_FAMILY, "bold" if bold else "normal"
    if bold and size >= 18 and sys.platform == "win32":
        return "Segoe UI Semibold", "normal"
    return FONT_FAMILY, "bold" if bold else "normal"


def font(size: int, weight: str = "normal", mono: bool = False) -> ctk.CTkFont:
    """CTkFont for CTk widgets. CTk's own widget scaling changes the size."""
    family, face = _face(size, weight, mono)
    return ctk.CTkFont(family=family, size=max(12, size), weight=face,
                       slant="italic" if weight == "italic" else "roman")


def tk_font(size: int, weight: str = "normal", mono: bool = False) -> tuple:
    """Font for ttk, tk and canvas text, which CTk does not scale."""
    family, face = _face(size, weight, mono)
    # Negative sizes are pixels, matching CTkFont. Positive Tk sizes are points.
    scaled = -max(10, round(max(12, size) * _scale()))
    if weight == "italic":
        return family, scaled, "italic"
    return (family, scaled, "bold") if face == "bold" else (family, scaled)


# ── Tables ────────────────────────────────────────────────────────────────────

def apply_treeview_style(style: ttk.Style) -> None:
    """Flat rows with room to breathe, for every table through the PiNT.Treeview style."""
    # Without the border element, only the rows are drawn. The card around the table frames it.
    style.layout("PiNT.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
    style.configure("PiNT.Treeview", background=PANEL, foreground=FG, fieldbackground=PANEL,
                    borderwidth=0, relief="flat", rowheight=max(26, px(36)), font=tk_font(13))
    # Before version 9, Tk adds four pixels of its own, which would put the text out of line with its heading.
    style.configure("PiNT.Treeview.Cell", padding=(px(8) - (4 if tk.TkVersion < 9 else 0), 0))
    style.configure("PiNT.Treeview.Heading", background=PANEL, foreground=FG_HINT,
                    bordercolor=PANEL, lightcolor=PANEL, darkcolor=PANEL, borderwidth=0,
                    padding=(px(8), px(9)), relief="flat", font=tk_font(12))
    style.map("PiNT.Treeview", background=[("selected", SELECT)], foreground=[("selected", FG)])
    style.map("PiNT.Treeview.Heading", background=[("active", RAISED)],
              foreground=[("active", FG)], relief=[("pressed", "flat")])
