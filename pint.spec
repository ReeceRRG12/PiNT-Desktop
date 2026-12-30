# -*- mode: python ; coding: utf-8 -*-

import os
from pathlib import Path
import runpy

from PyInstaller.utils.hooks import collect_data_files, collect_submodules, copy_metadata
from PyInstaller.utils.win32.winutils import update_exe_pe_checksum

ctk_datas = collect_data_files('customtkinter')

a = Analysis(
    ['pint.py'],
    pathex=[],
    binaries=[],
    datas=[
        # Keep the verified helper and its Cygwin runtime together, unmodified.
        *[('build/engine/' + name, 'engine') for name in (
            'iperf3.exe', 'cygwin1.dll', 'IPERF3-LICENSE.txt', 'CYGWIN_LICENSE',
            'COPYING', 'COPYING.LIB', 'COPYING.NEWLIB',
        )],
        ('LICENSE',            '.'),
        ('OPENSSL-LICENSE.txt', '.'),
        ('THIRD_PARTY.md',     '.'),
        ('logo.png',           '.'),
        ('logo.ico',           '.'),
        ('PiNT_InAppLogo.png', '.'),
        ('gui',                'gui'),
        ('network',            'network'),
        *ctk_datas,
        *copy_metadata('pint-flow'),
        *copy_metadata('zeroconf'),
        *copy_metadata('ifaddr'),
    ],
    hiddenimports=[
        *collect_submodules('zeroconf'),
        'ifaddr',
        'flow.brand',
        'flow.native',
        'flow.simulation',
        'gui',
        'gui.desktop',
        'gui.windows_terminal',
        'gui.draw',
        'gui.history',
        'gui.interface_picker',
        'gui.link_map',
        'gui.motion',
        'gui.native',
        'gui.rail',
        'gui.updates',
        'gui.port_tab',
        'gui.mdns_tab',
        'gui.ip_tab',
        'gui.export_tab',
        'gui.monitor_tab',
        'gui.flow_tab',
        'gui.flow_av',
        'network.flow_av_report',
        'network.flow_av_job',
        'network.flow_av_records',
        *collect_submodules('network.av'),
        'gui.tap_tab',
        'gui.tap_compare',
        'network.flow_client',
        'network.flow_discovery',
        'network.flow_engine',
        'network.flow_exchange',
        'network.flow_group',
        'network.flow_jobs',
        'network.flow_native',
        'network.flow_path',
        'network.flow_records',
        'network.flow_source',
        'network.tap_checks',
        'network.tap_incidents',
        'network.tap_qos',
        'network.tap_snapshots',
        'network.tap_listener',
        'network.tap_packets',
        'network.tap_sdp',
        'network.tap_state',
        'network.tap_streams',
        'gui.settings_tab',
        'gui.arp_tab',
        'gui.scan_run',
        'gui.listener_tab',
        'gui.portscan_tab',
        'gui.snmp_tab',
        'gui.scale_manager',
        'gui.theme',
        'gui.widgets',
        'network',
        'network.adapters',
        'network.capture_backend',
        'network.scanner',
        'network.lldp_parser',
        'network.cdp_parser',
        'network.discovery',
        'network.mdns_scanner',
        'network.arp_scanner',
        'network.arp_events',
        'network.arp_listener',
        'network.port_scanner',
        'network.snmp_query',
        'network.ip_info',
        'customtkinter',
        'darkdetect',
        'packaging',
        'PIL',
        'PIL._tkinter_finder',
        'psutil',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=['scripts/windows_libraries.py', 'scripts/openssl_runtime.py'],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

# PyInstaller can reuse an EXE that it takes to be up to date. The step below needs a new one.
Path(DISTPATH, 'pint.exe').unlink(missing_ok=True)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='pint',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=['iperf3.exe', 'cygwin1.dll'],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['logo.ico'],
    version='version_info.txt',
)

# PyInstaller's launcher runs before PiNT does, and needs the same care over which files it opens.
launcher = runpy.run_path(os.path.join(SPECPATH, 'scripts', 'windows_launcher.py'))
program = Path(exe.name)
program.write_bytes(launcher['search_windows_only'](program.read_bytes()))
update_exe_pe_checksum(exe.name)
