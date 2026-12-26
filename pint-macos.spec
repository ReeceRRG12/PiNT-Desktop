# Run python scripts/build_iperf.py before building on macOS.
# A native app for the build machine's architecture. Distribution signing and
# notarization require a separately configured Apple Developer identity.
import os
from PyInstaller.utils.hooks import collect_data_files, collect_submodules, copy_metadata

a = Analysis(
    ['pint.py'],
    pathex=[], binaries=[('build/engine/iperf3', 'engine')],
    datas=[('logo.png', '.'), ('PiNT_InAppLogo.png', '.'),
           ('LICENSE', '.'), ('OPENSSL-LICENSE.txt', '.'), ('THIRD_PARTY.md', '.'),
           ('build/engine/IPERF3-LICENSE.txt', 'engine'),
           ('network/flow_contract/run-v1.schema.json', 'network/flow_contract'),
           ('network/flow_contract/LICENSE', 'network/flow_contract'),
           *collect_data_files('network.av'),
           *copy_metadata('pint-flow'),
           *copy_metadata('zeroconf'), *copy_metadata('ifaddr'),
           *collect_data_files('customtkinter')],
    hiddenimports=[*collect_submodules('gui'), *collect_submodules('network'),
                   *collect_submodules('zeroconf'), 'ifaddr',
                   'flow.brand', 'flow.native', 'flow.simulation',
                   'PIL._tkinter_finder', 'psutil'],
    hookspath=[], hooksconfig={}, runtime_hooks=['scripts/openssl_runtime.py'], excludes=[], noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [], exclude_binaries=True, name='PiNT',
    debug=False, bootloader_ignore_signals=False, strip=False, upx=False,
    console=False, argv_emulation=False, target_arch=None,
    codesign_identity=os.environ.get('PINT_CODESIGN_IDENTITY'),
    entitlements_file=None,
)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name='PiNT')
app = BUNDLE(
    coll, name='PiNT.app', icon='logo.png', bundle_identifier='com.pinetworktools.pint',
    info_plist={
        'CFBundleDisplayName': 'PiNT',
        'CFBundleShortVersionString': '2.0.6',
        'CFBundleVersion': '2.0.6',
        'CFBundleGetInfoString': 'PiNT Desktop 2.0.6',
        'NSBonjourServices': ['_pint-flow._tcp'],
        'NSHighResolutionCapable': True,
        'NSLocalNetworkUsageDescription':
            'PiNT finds Flow servers, switches and devices on the network you select.',
    },
)
