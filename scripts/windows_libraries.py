"""Runs first in the packaged Windows app, before PiNT and its libraries load. See runtime_hooks in pint.spec.

PiNT.exe is often opened from Downloads. Windows looks there for most libraries before it looks
in its own folder, so a file left there under the right name would run inside PiNT.
"""


def use_genuine_libraries():
    import ctypes
    import nt
    import os
    import sys

    # Libraries that Python opens by name, such as wpcap.dll when Npcap is missing.
    # Search only Windows' own folder and the one where PiNT's files are unpacked.
    nt._LOAD_LIBRARY_SEARCH_DEFAULT_DIRS = nt._LOAD_LIBRARY_SEARCH_SYSTEM32 | nt._LOAD_LIBRARY_SEARCH_USER_DIRS

    # Libraries that other libraries need. Python cannot change where Windows looks for those, but
    # Windows uses one that is already open. So open the genuine one for each name beside PiNT.
    folder = os.path.dirname(sys.executable)
    windows = os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "System32")
    if os.path.normcase(folder) == os.path.normcase(windows):
        return  # These are the genuine ones, and there are thousands.
    try:
        names = os.listdir(folder)
    except OSError:
        return
    for name in names:
        # Windows can hold two sets of these two, and Scapy chooses between them.
        if not name.lower().endswith(".dll") or name.lower() in ("wpcap.dll", "packet.dll"):
            continue
        packaged = os.path.join(sys._MEIPASS, name)
        try:
            if os.path.isfile(packaged):
                ctypes.WinDLL(packaged)
            else:
                ctypes.WinDLL(name, winmode=nt._LOAD_LIBRARY_SEARCH_SYSTEM32)
        except OSError:
            pass  # Neither PiNT nor Windows has a library of that name.


use_genuine_libraries()
del use_genuine_libraries  # All start-up scripts share their names with pint.py.
