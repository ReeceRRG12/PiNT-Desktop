"""Stops PyInstaller's Windows launcher from using files beside PiNT.exe. pint.spec runs this on the finished EXE.

The launcher starts before any of PiNT's code, so windows_libraries.py cannot help it. It opens two of
Microsoft's runtime files by name. It wants Windows' own copies, so that nothing else can hold on to
PiNT's when it closes, but it looks in the folder that PiNT.exe is in first.
"""

import re

# LoadLibraryExW(name, NULL, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS), as it is in the launcher's 64-bit code.
OPEN_BY_NAME = re.compile(rb"(\x33\xD2\x41\xB8)\x00\x10\x00\x00(?=.{0,8}?\xFF\x15)", re.DOTALL)


def search_windows_only(program):
    """Return the EXE's bytes with that call changed to LOAD_LIBRARY_SEARCH_SYSTEM32."""
    program, count = OPEN_BY_NAME.subn(lambda call: call[1] + b"\x00\x08\x00\x00", program)
    if count != 1:
        raise RuntimeError(f"Expected one call to change in PyInstaller's launcher, but found {count}. See where "
                           "this version looks for VCRUNTIME140.dll, then update scripts/windows_launcher.py.")
    return program
