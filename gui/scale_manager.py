import sys

import customtkinter as ctk

_scale: float = 1.0
# Logical space for the borders and title bar that Windows adds around the window.
_FRAME_WIDTH, _FRAME_HEIGHT = 16, 40


def _windows_screen(root) -> tuple | None:
    """Return the edges of the space the taskbar leaves free, then where Windows put the window.

    These are real pixels on the monitor the window is on. Other systems give no answer.
    """
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes

    class MonitorInfo(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("screen", wintypes.RECT),
                    ("usable", wintypes.RECT), ("flags", wintypes.DWORD)]

    user32 = ctypes.WinDLL("user32")
    user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
    user32.MonitorFromWindow.argtypes = [wintypes.HWND, wintypes.DWORD]
    user32.MonitorFromWindow.restype = wintypes.HMONITOR
    user32.GetMonitorInfoW.argtypes = [wintypes.HMONITOR, ctypes.POINTER(MonitorInfo)]
    window, frame = int(root.wm_frame(), 16), wintypes.RECT()
    info = MonitorInfo(size=ctypes.sizeof(MonitorInfo))
    monitor = user32.MonitorFromWindow(window, 2)  # MONITOR_DEFAULTTONEAREST
    if not (user32.GetWindowRect(window, ctypes.byref(frame))
            and user32.GetMonitorInfoW(monitor, ctypes.byref(info))):
        return None
    usable = info.usable
    return usable.left, usable.top, usable.right, usable.bottom, frame.left, frame.top


def window_size(root) -> tuple:
    """Return logical CTk dimensions that leave room for system bars and borders.

    CTk applies the Windows display scaling to geometry itself. Tk measures the screen
    before CTk turns on DPI awareness, so Tk's figure already has that scaling taken off.
    Taking it off again would open a small window, so ask Windows for the real size.
    """
    width, height = root.winfo_screenwidth() - 64, root.winfo_screenheight() - 112
    screen = _windows_screen(root)
    if screen:
        left, top, right, bottom, _, _ = screen
        scaling = max(0.1, root._get_window_scaling())
        width = int((right - left) / scaling) - _FRAME_WIDTH
        height = int((bottom - top) / scaling) - _FRAME_HEIGHT
    return min(1240, max(1, width)), min(820, max(1, height))


def window_position(root) -> str:
    """Return where to open the window, as the end of a geometry string.

    Windows opens each window further down and right than the last, so a large one could run
    under the taskbar. Keep that position if the window fits there, or pull it back until it does.
    """
    screen = _windows_screen(root)
    if not screen:
        return ""
    _, _, right, bottom, x, y = screen
    scaling = max(0.1, root._get_window_scaling())
    width, height = window_size(root)
    x = min(x, right - round((width + _FRAME_WIDTH) * scaling))
    y = min(y, bottom - round((height + _FRAME_HEIGHT) * scaling))
    return f"+{x}+{y}"


def detect_scale(root) -> float:
    """Compact controls on smaller logical screens; keep native DPI scaling."""
    width, height = window_size(root)
    return 0.9 if width < 1120 or height < 720 else 1.0


def apply_scale(scale: float) -> None:
    """Apply a control density before building widgets, in addition to OS DPI."""
    global _scale
    _scale = scale
    ctk.set_widget_scaling(scale)


def current_scale() -> float:
    return _scale
