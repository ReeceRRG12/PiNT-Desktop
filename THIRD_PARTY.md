# PiNT Desktop measurement engine notices

PiNT Desktop and the build code adapted from PiNT Flow are copyright (c) 2026
ReeceRRG12 and distributed under the [MIT licence](LICENSE). The separate
measurement executable and its runtime carry their own notices.

## OpenSSL

Desktop 2.1.0 packages [OpenSSL 3.5.10](https://github.com/openssl/openssl/releases/tag/openssl-3.5.10)
with Python and also links it statically into cryptography 50.0.2 for PiNT Flow.
Copyright The OpenSSL Project Authors. See the [Apache 2.0 licence](OPENSSL-LICENSE.txt)
included with the app. The release build uses unmodified OpenSSL source and disables
its optional legacy provider for cryptography.

## Native Flow library

The [PiNT Flow 0.6.7 library](https://github.com/ReeceRRG12/PiNT-Flow/tree/v0.6.7)
supplies the native IP test and in-memory simulation. Desktop includes the
[MIT licence](network/flow_contract/LICENSE) and uses the base Python package
without its optional Qt interface.

- Source commit `034648deb983f5fc96bbbb8d176993092e329c86` (tag `v0.6.7`)
- Wheel [`pint_flow-0.6.7-py3-none-any.whl`](vendor/pint_flow-0.6.7-py3-none-any.whl)
- SHA-256 `0855d567ab301abd8403a704d256c9cfafcd3031fa0e491560a2e05e44a47723`

Desktop includes the [AV v1 kit](network/av/v1/README.md), scoring, parser and paired
client adapted from [PiNT Flow 0.6.7](https://github.com/ReeceRRG12/PiNT-Flow/tree/034648d/flow/av)
under its [MIT licence](network/av/LICENSE). Desktop uses its own process owner,
the bundled Flow library’s plan and address helpers, and the AV-specific invitation transport.

Desktop browses for Flow servers and reads Dante device names with [python-zeroconf](https://github.com/python-zeroconf/python-zeroconf) (LGPL-2.1-or-later) and [ifaddr](https://github.com/pydron/ifaddr) (MIT). The app includes their licences in the respective `.dist-info` directories.

## iPerf3

The Windows x64, Apple Silicon and Intel Mac packages include a separate copy of
[ESnet iPerf3 3.22.2](https://downloads.es.net/pub/iperf/iperf-3.22.2.tar.gz).
The build checks the source archive against SHA-256
`b9c1cc6c7e16152e0fff7921bd3a88d9d242c4670edf4df6ef815e89d9b260a4`
and compiles the unmodified source with `--disable-shared --without-openssl`.
This build does not support iPerf3 authentication.

`IPERF3-LICENSE.txt` contains the original copyright notices, conditions,
disclaimers and component licences. On macOS, open the app's package contents
and look in `Contents/Resources/engine`. The Windows executable extracts the
notices beside the helper in its temporary `engine` directory while it runs.
For a separate copy, see `PiNT-Desktop-engine-notices.zip` in the matching
[PiNT Desktop release](https://github.com/ReeceRRG12/PiNT-Desktop/releases).

## Cygwin on Windows

The Windows helper loads the unmodified x64 `cygwin1.dll` from Cygwin
3.6.12-1. No system Cygwin installation is needed to use PiNT Desktop.
The runtime includes software distributed under the GNU Lesser General
Public License version 3 or later with the Cygwin linking exception.
The helper directory and the notices archive include `CYGWIN_LICENSE`,
`COPYING`, `COPYING.LIB` and `COPYING.NEWLIB`.

The matching source archive is `cygwin-3.6.12-1-src.tar.xz`. Distribute it
alongside the Windows executable and the notices archive. The
[upstream source package](https://mirrors.dotsrc.org/cygwin/src/release/cygwin/cygwin-3.6.12-1-src.tar.xz)
contains the Newlib/Cygwin sources and the Cygport build recipe. To rebuild,
extract the archive and run `cygport cygwin.cygport all` in the extracted
directory with the required Cygwin development packages installed.
[The build script](scripts/build_iperf.py) records the SHA-512 digests of both
the source and binary archives.

## PyInstaller's launcher on Windows

The Windows executable starts with the launcher from
[PyInstaller 6.22.3](https://github.com/pyinstaller/pyinstaller/tree/v6.22.3/bootloader).
It is licensed under the
[GNU General Public License version 2 or later, with an exception for packaged programs](https://github.com/pyinstaller/pyinstaller/blob/v6.22.3/COPYING.txt).
From Desktop 1.9.1 (24 December 2026), the Windows build changes one setting in
it: where it looks for two Microsoft runtime files.
[scripts/windows_launcher.py](scripts/windows_launcher.py) makes the whole
change. The Mac apps use the launcher unchanged.
