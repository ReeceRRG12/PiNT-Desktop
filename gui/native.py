"""Small requests to macOS and Windows that Tk does not offer."""

import ctypes
from pathlib import Path
import sys


def _objc():
    """Return a function that sends one Objective-C message. AppKit is already loaded by Tk."""
    from ctypes import c_char_p, c_void_p, cast

    library = ctypes.CDLL("/usr/lib/libobjc.A.dylib")
    for name in ("objc_getClass", "sel_registerName"):
        getattr(library, name).restype = c_void_p
        getattr(library, name).argtypes = [c_char_p]
    address = cast(library.objc_msgSend, c_void_p).value

    def send(target, message, *arguments, returns=c_void_p):
        target = library.objc_getClass(target) if isinstance(target, bytes) else target
        call = ctypes.CFUNCTYPE(returns, c_void_p, c_void_p, *(kind for kind, _ in arguments))(address)
        return call(target, library.sel_registerName(message), *(value for _, value in arguments))
    return send


def mac_application(identifier):
    """Ask Launch Services for its preferred copy, even if other builds exist."""
    send = _objc()
    workspace = send(b"NSWorkspace", b"sharedWorkspace")
    name = send(b"NSString", b"stringWithUTF8String:", (ctypes.c_char_p, identifier.encode()))
    url = send(workspace, b"URLForApplicationWithBundleIdentifier:", (ctypes.c_void_p, name))
    path = send(url, b"fileSystemRepresentation", returns=ctypes.c_char_p)
    return Path(path.decode()) if path else None


def animations_wanted():
    """Whether the computer's own settings allow animations. Anything unexpected counts as yes."""
    try:
        if sys.platform == "win32":
            shown = ctypes.c_int(1)
            # SPI_GETCLIENTAREAANIMATION
            ctypes.WinDLL("user32").SystemParametersInfoW(0x1042, 0, ctypes.byref(shown), 0)
            return bool(shown.value)
        if sys.platform == "darwin":
            send = _objc()
            workspace = send(b"NSWorkspace", b"sharedWorkspace")
            return not workspace or not send(
                workspace, b"accessibilityDisplayShouldReduceMotion", returns=ctypes.c_bool)
    except Exception:
        pass
    return True


def show_icon(window):
    """Give a dialog PiNT's icon on Windows, where it would otherwise get CustomTkinter's."""
    if sys.platform == "win32":
        try:
            window.iconbitmap(str(Path(getattr(sys, "_MEIPASS", Path(__file__).parents[1]), "logo.ico")))
        except Exception:
            pass


def blend_title_bar(window, colour):
    """Give the title bar the window's own colour. Windows 10 keeps its standard dark one."""
    try:
        red, green, blue = (int(colour[i:i + 2], 16) for i in (1, 3, 5))
        if sys.platform == "win32":
            handle, shade = int(window.wm_frame(), 16), ctypes.c_int(blue << 16 | green << 8 | red)
            # DWMWA_CAPTION_COLOR
            ctypes.WinDLL("dwmapi").DwmSetWindowAttribute(
                ctypes.c_void_p(handle), 35, ctypes.byref(shade), ctypes.sizeof(shade))
        elif sys.platform == "darwin":
            from ctypes import c_bool, c_double, c_ulong, c_void_p
            send = _objc()
            shade = send(b"NSColor", b"colorWithSRGBRed:green:blue:alpha:",
                         *((c_double, part / 255) for part in (red, green, blue)), (c_double, 1.0))
            every = send(send(b"NSApplication", b"sharedApplication"), b"windows")
            for index in range(send(every, b"count", returns=c_ulong)):
                one = send(every, b"objectAtIndex:", (c_ulong, index))
                send(one, b"setTitlebarAppearsTransparent:", (c_bool, True), returns=None)
                send(one, b"setBackgroundColor:", (c_void_p, shade), returns=None)
    except Exception:
        pass
