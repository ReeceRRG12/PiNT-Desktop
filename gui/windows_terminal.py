"""Windows PiNT Terminal registration and standard-user process creation."""

import ctypes as ct
from ctypes import wintypes as wt
import ntpath
import os
import subprocess
import sys


def registered_terminal():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\PiNT\PiNT Terminal") as key:
            exe, kind = winreg.QueryValueEx(key, "executable")
            if kind != winreg.REG_SZ or not isinstance(exe, str):
                return None
            # A rooted path without a drive still depends on Desktop's current drive.
            drive, tail = ntpath.splitdrive(exe)
            if (not drive or not tail.startswith(("\\", "/")) or
                    ntpath.normcase(exe).startswith(("\\\\?\\", "\\\\.\\")) or
                    not exe.lower().endswith(".exe") or '"' in exe or "\0" in exe or
                    not os.path.isfile(exe)):
                return None
            try:
                version, kind = winreg.QueryValueEx(key, "version")
            except OSError:
                return exe, None
            return exe, version if kind == winreg.REG_SZ else None
    except OSError:
        return None


class _StartupInfo(ct.Structure):
    _fields_ = ([("cb", wt.DWORD), ("reserved", wt.LPWSTR), ("desktop", wt.LPWSTR),
                 ("title", wt.LPWSTR)] +
                [(name, wt.DWORD) for name in ("x", "y", "cx", "cy", "cols", "rows", "fill", "flags")] +
                [("show", wt.WORD), ("size", wt.WORD), ("data", ct.c_void_p),
                 ("stdin", wt.HANDLE), ("stdout", wt.HANDLE), ("stderr", wt.HANDLE)])


class _ProcessInfo(ct.Structure):
    _fields_ = [("process", wt.HANDLE), ("thread", wt.HANDLE),
                ("pid", wt.DWORD), ("tid", wt.DWORD)]


def _check(result):
    if not result:
        raise ct.WinError(ct.get_last_error())
    return result


class _Windows:
    """Use the signed-in desktop's own token when PiNT is elevated and the desktop is not."""

    def __init__(self):
        self.kernel = ct.WinDLL("kernel32", use_last_error=True)
        self.security = ct.WinDLL("advapi32", use_last_error=True)
        self.user = ct.WinDLL("user32", use_last_error=True)
        self.kernel.OpenProcess.restype = wt.HANDLE
        self.kernel.CloseHandle.argtypes = [wt.HANDLE]
        self.kernel.SetDllDirectoryW.argtypes = [wt.LPCWSTR]
        self.user.GetShellWindow.restype = wt.HWND
        self.user.GetWindowThreadProcessId.argtypes = [wt.HWND, ct.POINTER(wt.DWORD)]
        self.security.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ct.POINTER(wt.HANDLE)]
        self.security.GetTokenInformation.argtypes = [
            wt.HANDLE, ct.c_int, ct.c_void_p, wt.DWORD, ct.POINTER(wt.DWORD)]
        self.security.EqualSid.argtypes = [ct.c_void_p, ct.c_void_p]
        self.security.CreateProcessWithTokenW.argtypes = [
            wt.HANDLE, wt.DWORD, wt.LPCWSTR, wt.LPWSTR, wt.DWORD, ct.c_void_p, wt.LPCWSTR,
            ct.POINTER(_StartupInfo), ct.POINTER(_ProcessInfo)]

    def _info(self, token, kind, result):
        _check(self.security.GetTokenInformation(token, kind, ct.byref(result), ct.sizeof(result),
                                                  ct.byref(wt.DWORD())))
        return result

    def elevated(self, token):
        return bool(self._info(token, 20, wt.DWORD()).value)  # TokenElevation

    def same_user(self, first, second):
        # TOKEN_USER starts with a pointer into the buffer, followed by the SID.
        users = [self._info(token, 1, ct.create_string_buffer(256)) for token in (first, second)]
        return self.security.EqualSid(*(ct.c_void_p.from_buffer(user) for user in users))

    def desktop_token(self):
        pid = wt.DWORD()
        _check(self.user.GetWindowThreadProcessId(_check(self.user.GetShellWindow()), ct.byref(pid)))
        process = _check(self.kernel.OpenProcess(0x1000, False, pid))  # PROCESS_QUERY_LIMITED_INFORMATION
        try:
            token = wt.HANDLE()
            # TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY
            _check(self.security.OpenProcessToken(process, 0x000B, ct.byref(token)))
            return token
        finally:
            self.kernel.CloseHandle(process)

    def start_standard(self, current, argv, flags):
        """Return False if the desktop is elevated too, so this user has no standard token."""
        token = self.desktop_token()
        try:
            if not self.same_user(current, token):
                raise OSError("No standard desktop token for this user")
            if self.elevated(token):
                return False
            startup = _StartupInfo(cb=ct.sizeof(_StartupInfo))
            process = _ProcessInfo()
            # Windows supplies the user's own environment. Pass the executable
            # explicitly so spaces in a portable installation path are unambiguous.
            command = ct.create_unicode_buffer(subprocess.list2cmdline(argv))
            _check(self.security.CreateProcessWithTokenW(
                token, 0, argv[0], command, flags, None, None, ct.byref(startup), ct.byref(process)))
            self.kernel.CloseHandle(process.thread)
            self.kernel.CloseHandle(process.process)
            return True
        finally:
            self.kernel.CloseHandle(token)


def start(argv, env, *, console=False):
    win = _Windows()
    current = wt.HANDLE(-4)  # GetCurrentProcessToken, a Windows 10+ pseudo-handle
    flags = subprocess.CREATE_NEW_CONSOLE if console else 0
    bundle = getattr(sys, "_MEIPASS", None)
    if bundle:
        _check(win.kernel.SetDllDirectoryW(None))
    try:
        try:
            # With User Account Control off, or signed in as the built-in Administrator, everything
            # on the desktop is elevated. Open the client the way the desktop itself would.
            if win.elevated(current) and win.start_standard(current, argv, flags):
                return
        except OSError as error:
            raise RuntimeError("Could not open a terminal without administrator rights. "
                               "Reopen PiNT Desktop normally and try again.") from error
        options = {"env": env} if bundle else {}
        if flags:
            options["creationflags"] = flags
        subprocess.Popen(argv, **options)
    finally:
        if bundle:
            _check(win.kernel.SetDllDirectoryW(bundle))
