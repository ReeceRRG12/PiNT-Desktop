# Pi Network Tools - PiNT Desktop 🍺  
Formerly PiNT-Portable and Port Identifier.

![Source version](https://img.shields.io/badge/source-2.1.3-blue)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS-lightgrey)
![Protocol](https://img.shields.io/badge/protocols-LLDP%20%7C%20CDP%20%7C%20FDP%20%7C%20mDNS%20%7C%20ARP%20%7C%20SNMP-green)
[![Website](https://img.shields.io/badge/website-pinetworktools.com-blue)](https://pinetworktools.com)

A lightweight desktop network tool for field technicians, with Windows executable and macOS app builds. Reads switch port announcements using LLDP, CDP and FDP, discovers mDNS/Bonjour devices, graphs visible Ethernet traffic, listens for ARP or sweeps a subnet, scans hosts for open ports, and queries SNMP-enabled devices. No complex network tools required.

---

## 🚀 Features

- **Port ID** listens for LLDP, Cisco CDP and Foundry FDP on the selected adapter. The first usable announcement supplies the whole result. FDP can pass through switches, so confirm the port and advertised IP before use. See [Port ID evidence](docs/port-id.md).
- **Multi-vendor LLDP support:** tested with TP-Link, Ruckus, UniFi and more
- **Port ID card layout:** Switch, Port, Protocol, Model, IP and VLAN displayed as live info cards. If the switch also sends a port description or ID, it appears beneath the port
- **Network adapter picker:** lists your current interfaces each time you open it, with a recommended highlight, and remembers your choice for the session. Scans then stay on that adapter. Choose Auto-detect to let your computer pick the route, for example to reach a host over a VPN
- **Quick Launch buttons:** open a switch address in PiNT Terminal for SSH or Telnet, or in your browser for HTTP or HTTPS. If the switch advertises several, choose one on the IP card
- **Port Monitor tab:** displays negotiated link speed and duplex; tracks dropped and errored packets since monitoring started for basic cable-test feedback, with a history of each reading and a count of lost links
- **[PiNT Flow](docs/flow/README.md)** finds advertised Flow servers on the selected adapter and measures LAN upload and download speeds. Choose a limited test for diagnostics or use the separate iPerf3 client and five-minute server.
- **[AV video path](docs/flow/README.md#av-video-path)** in PiNT Flow checks which DM-NVX-363 settings or custom bitrates fit a proposed path with headroom. Try the offline examples first. Live tests need an authorised maintenance window or isolated network and a compatible AV peer.
- **[PiNT Tap](docs/tap/README.md)** listens at one switch port on a Dante or AES67 network. It shows the IGMP querier, PTP clock leaders and Dante devices, and flags likely multicast faults. It can watch a stream passively, show what changed around a dropout and compare a soundcheck or another port.
- **mDNS / Bonjour browser:** discovers devices broadcasting on the local network
- **Main or all services** switches between common services and the full list PiNT recorded. Some background services are always hidden. Copy follows the view and search filter. CSV includes the full recorded list.
- **mDNS address resolution:** prefers advertised SRV-target A/AAAA records, using the packet source as a fallback; proxy responses retain the service device address
- **Extended IP & DHCP tab:** full adapter detail including DHCP server, lease info and scope options such as TFTP servers (66 and 150), boot file and search domains
- **Colour-coded DHCP options:** flags standard, notable and unknown scope options at a glance
- **[PiNT Listener](docs/listener.md)** passively displays ARP requests and replies, probes, announcements and possible duplicate IPv4 addresses on one selected adapter. Optionally graph visible traffic, compare top sources and investigate suspected broadcast or multicast storms. Stop to preview a redacted CSV.
- **ARP Scanner** suggests a subnet from the selected adapter and lists IPv4 devices that answer. It shows IP and MAC addresses and any hostnames it can resolve. Export the list as XLSX for PiNT Live.
- **Port Scanner:** TCP connect-scan any host with presets (Top 20, Top 100, Web) or a custom port range; shows open ports with service name hints and a live progress bar
- **SNMP Query:** GET or WALK any SNMP v1/v2c device using a community string; includes common OID presets for system info, interfaces, ARP table, routing table and LLDP remote table; no external dependencies
- **Session workbook** saves Port ID, IP and mDNS results to XLSX, with Flow and AV sheets when present.
- **Export to CSV:** save mDNS scan results for reporting
- **Copy to clipboard:** paste results directly into Teams or email. Click any value on Port ID or IP & DHCP to copy just that
- **Modern desktop UI:** grouped navigation, clear result cards, sortable tables, a line that shows progress, and window sizing that respects display height and native DPI. Animations can be turned off
- **Capture setup guidance:** opens the official Npcap download page when needed on Windows
- **Saved preferences:** scan times, monitor interval, terminal choice, animations and update checks persist across launches
- **Software updates** in About check for stable releases and download a verified package for your device. See [Updating PiNT](#updating-pint) for the one-off manual update.
- **Desktop bundles:** Windows `.exe` and macOS `.app`; Python is included

---

## 📦 Download

Visit **[pinetworktools.com](https://pinetworktools.com)** for more info, screenshots and feature overview.

Download the [latest stable release of PiNT Desktop](https://github.com/ReeceRRG12/PiNT-Desktop/releases/latest).
Choose the file ending in the suffix for your device.

- Windows x64 uses `-windows-x64.exe`
- Mac with Apple Silicon uses `-macos-arm64.dmg`
- Mac with Intel uses `-macos-x64.dmg`

No Python installation is required. Open the Mac DMG and drag `PiNT.app` to Applications.
The same Mac app is also available as a ZIP, which the in-app updater downloads.
You can also download [v1.6.0](https://github.com/ReeceRRG12/PiNT-Desktop/releases/tag/v1.6.0).
The `stable` branch tracks the published stable source.

### Updating PiNT

**Using 1.7.1 or earlier?** [Download the latest stable release](https://github.com/ReeceRRG12/PiNT-Desktop/releases/latest)
and install it manually once. Versions 1.7.0 and 1.7.1 check the old repository
address and cannot follow the redirect. Earlier versions have no in-app updater.

**Using 1.8.0 Beta 1 or later?** The in-app updater offers newer stable releases when published.

1. In **About PiNT**, choose **Check for updates**. PiNT checks the latest
   stable GitHub release in the background and shows the release notes if a
   newer version is available.
2. Select **Download update** and choose a local folder, or select **Not now**.
   PiNT checks the package size and SHA-256 against the release metadata before
   saving the file. It leaves existing files alone. You can cancel during transfer.
3. Export any scan results you need and quit PiNT when ready. On Windows, use
   the new EXE in place of the old one. On Mac, extract the ZIP and replace
   `PiNT.app`. Saved preferences are kept. Installation and restart stay manual.

For automatic checks, turn on **Check for updates when PiNT starts** under
**Settings**. This is off by default.
Launch checks stay quiet offline or when no update is available. Only the
version check runs automatically. PiNT sends no scan results, adapter details
or credentials to GitHub. Checks use the system internet connection.

If a download cannot be verified, PiNT discards it. Use a local Downloads
folder if a removable drive cannot preserve internet download information.
The SHA-256 check detects corruption. On Mac, macOS also verifies the app’s signature.

---

## ⚙️ Requirements and platform setup

- Windows 10/11, or macOS with a build matching Apple Silicon / Intel.
- Wired Ethernet connected to a managed switch for LLDP, CDP or FDP port identification.
- For a [PiNT Flow Quick Test](docs/flow/README.md), use an authorised server that accepts two connections. On macOS, select Wi-Fi to test it even with Ethernet attached. Flow works without packet capture.
- Packet capture access for Port ID, ARP Scanner, PiNT Listener, mDNS capture, PiNT Tap and DHCP scope probing.
- For SSH and Telnet, see [Opening a terminal from Port ID](#opening-a-terminal-from-port-id).

On **Windows**, install [Npcap](https://npcap.com/#download) with permissions
appropriate to your account. Administrator access is needed to install the driver;
capture privileges depend on its installation options.

On **macOS**, packet capture uses the system's BPF devices. Configure capture access
with an administrator-approved setup, such as the optional ChmodBPF package in the
[official Wireshark installer](https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallOSXInstall.html).
PiNT does not change capture permissions. Ordinary TCP/SNMP queries and reading local
IP configuration do not require raw packet access. If access is missing, capture
panels report a setup error rather than a misleading empty result.

The Windows executable remains unsigned. Starting with 2.1.3, the official
Mac release packages use Apple Developer ID signing and notarisation. The
updater ZIP contains the same signed, stapled app as the DMG for your Mac.
Use the release downloads above. Ordinary CI builds are for validation only.

### Opening a terminal from Port ID

Once a switch advertises a management address, choose **SSH** or **Telnet**.
[PiNT Terminal](https://pinetworktools.com/terminal#downloads) 0.7.6 or later
opens with that protocol and the IPv4 or IPv6 address filled in. You decide
when to connect. Desktop sends no credentials.

- On Windows, open the packaged PiNT Terminal once after downloading or moving
  it. Desktop uses the path and version saved by Terminal. Older Windows
  copies did not register a path, so Desktop treats them as missing.
- On Apple Silicon with macOS 15.4 or later, macOS selects the installed copy.
  If Desktop finds an older copy or cannot read its version, it opens the app
  and copies the address for you to paste.
- If Desktop cannot find Terminal, it opens the download page. Offline, return
  to Port ID and choose the smaller button beside the message. Desktop remembers
  that choice for both protocols. Use **Settings → SSH and Telnet** to change it.
- The system option opens macOS Terminal or, on Windows, PuTTY if available,
  then Windows OpenSSH or Telnet. System Telnet needs a client installed.
  Intel Macs and Macs running an earlier macOS always use the system option.

## What's new in 2.1.3

- Developer ID signing and Apple notarisation for the Apple Silicon and Intel Mac downloads.
- No feature changes. See the [2.1.3 release notes](docs/release-notes-2.1.3.md).

## What's new in 2.1.2

- Stopping an iPerf3 test on a Mac no longer lists it as failed when iPerf3 closes at the same moment. Timed-out tests, the temporary server and AV video path steps get the same fix.
- Nothing else has changed since 2.1.1. See the [2.1.2 release notes](docs/release-notes-2.1.2.md).

## What's new in 2.1.1

- Port ID captures in promiscuous mode again, keeps a switch announcement that has one damaged field, and lets you choose between several management addresses.
- PiNT Listener flags storms that are too fast to capture in full, and keeps finding possible duplicate addresses in long runs. PiNT Tap keeps judging the clock and queriers after this computer drops a packet.
- SNMP WALK reads large switches and stacks, up to 25,000 rows or five minutes. SSH and Telnet open on Windows PCs whose desktop runs as administrator.
- See the [2.1.1 release notes](docs/release-notes-2.1.1.md) for every fix and what has not been tested.

## What's new in 2.1.0

- Open **Diagnose → PiNT Listener**, select an adapter and choose **ARP + visible traffic** to graph packets/s and bits/s. ARP only remains the default.
- Set local thresholds for sustained broadcast or multicast traffic. Review sources and capture quality before drawing conclusions about a wider network.
- See the [2.1.0 release notes](docs/release-notes-2.1.0.md) and [Listener guide](docs/listener.md). Live capture and the default thresholds remain untested on physical networks.

## What's new in 2.0.9

- PiNT Listener shows timestamped ARP, counts and mean rates by operation and sender, and evidence of possible duplicate addresses.
- Port ID validates tagged CDP and LLDP and exports the observed adapter and time. Changing adapter clears previous scan actions. ARP Scanner and SNMP Query now support cancellation and limit long jobs.
- See the [2.0.9 release notes](docs/release-notes-2.0.9.md).

## What's new in 2.0.8

- Port ID recognises Foundry Discovery Protocol. FDP results expire at the advertised hold time and stay in session history.
- See the [2.0.8 release notes](docs/release-notes-2.0.8.md).

## What's new in 2.0.7

- Port ID opens PiNT Terminal for SSH and Telnet. You can keep using your existing client when working offline.
- See the [2.0.7 release notes](docs/release-notes-2.0.7.md).

## What's new in 2.0.6

- Port ID ignores withdrawn neighbours. Device searches and exports handle changed addresses, printer subtypes, filtered copies and damaged text.
- Tap keeps sender and timing evidence separate. Flow reports small UDP losses and refreshes the selected source after adapter changes.
- See the [release notes](docs/release-notes-2.0.6.md) for the full list.

## What's new in 2.0.5

- PiNT Flow 0.6.7 closes a stalled LAN speed test when you press **Stop** or the test times out.
- Desktop keeps valid results when the last data takes up to three seconds to arrive. See the [release notes](docs/release-notes-2.0.5.md).

## What's new in 2.0.4

- Open **Speed & AV → PiNT Flow → AV video path**. Review one profile or step up the UDP load and confirm the best clean rate for 30 seconds. Standalone Flow is unnecessary on this laptop.
- Save the shared JSON, copy a summary for IT or export the trials in the session workbook. PiNT Tap labels overlapping observations as synthetic test periods.
- Desktop AV checks are offline. Live pairing and physical paths still need verification. See the [field guide](docs/flow/README.md#av-video-path) and [release notes](docs/release-notes-2.0.4.md).

## What's new in 2.0.3

- Follow media and clock DSCP markings separately in PiNT Tap.
- Watch one stream already reaching this port for two minutes. Mark a dropout to see the ten seconds either side.
- Compare labelled local snapshots and export redacted evidence. See the [Tap field guide](docs/tap/README.md)
  and [release notes](docs/release-notes-2.0.3.md).

## What's new in 2.0.2

- Update OpenSSL to 3.5.10 LTS for the updater and PiNT Flow on all three platforms.
- Stop asking for the optional legacy provider that caused a startup warning on Intel Macs.
- Check both OpenSSL versions, certificate loading and TLS 1.3 in each finished package.
- See the [release notes](docs/release-notes-2.0.2.md) for the full change list.

## What's new in 2.0.1

- PiNT Tap checks the whole multicast group before joining. It leaves existing traffic alone even
  when another UDP port is in use.
- Select a stream to fill in its address, port and VLAN. Tap keeps separate VLANs apart and detects
  interruptions even when other traffic continues.
- Repeated packets can no longer hide a lost RTP packet or PTP Sync message.
- PiNT Flow and Tap prevent overlapping speed tests and stream checks. You can still listen while testing.
- Drag long tables and text boxes by any part of the scrollbar handle.
- See the [release notes](docs/release-notes-2.0.1.md) for details and test coverage.

## What's new in 2.0.0

- Redesign every page, with new icons, clearer results and calmer colours. The sidebar now has its
  own **Speed & AV** group for PiNT Flow and PiNT Tap.
- Replace the old progress bars. The line under each page now shows progress, and Port ID draws the
  cable between your computer and the switch.
- Turn animations off in **Settings** if you prefer. They always stop during a PiNT Flow speed test.
- List and check multicast streams in PiNT Tap, and count clock messages that never arrive.
- Show the history of the link in Monitor, and how many times it was lost.
- Click a value on Port ID or IP & DHCP to copy it. Settings are saved as you change them.
- Never send with the stand-in hardware address that macOS 27 can show to apps.

The [release notes](docs/release-notes-2.0.0.md) list every change and what has been tested.

## What's new in 1.9.1

- Read the current adapters, addresses and routes before each scan. ARP Scanner, Port Scanner
  and SNMP Query now stay on the adapter you chose.
- Sweep large subnets fully in ARP Scanner, and say if a sweep was cut short.
- Check each VLAN separately in PiNT Tap, and stop counting a PTPv2 clock as Dante's.
- Keep the result when you stop an iPerf3 test in the Windows app.
- Show Down in Monitor for a Mac port with no cable, and read duplex and high speeds from the
  adapter on Windows.
- Fix SNMP table presets, Port ID details in PiNT Flow, accents in the mDNS CSV and long
  messages that hid buttons.
- Be stricter about which programs and libraries PiNT uses on Windows.
- See the [release notes](docs/release-notes-1.9.1.md) for every change and what was tested.

## What's new in 1.9.0

- Add **Diagnose → PiNT Tap** for Dante and AES67 networks. One page shows the IGMP
  querier, the PTP clock leader and the Dante devices heard at this port.
- Flag two leaders in one clock domain as a likely multicast fault. One PTPv1 and one
  PTPv2 leader is treated as normal, because AES67 uses both.
- Show whether other devices' IGMP joins reach this port, which suggests that multicast
  is not being filtered on the way.
- Copy a plain summary for a ticket.
- Fix blank pages on Mac. Going back to a PiNT Flow page could show nothing until the
  window was resized. The custom port boxes and Flow's Export menu had the same fault.
- Open at the right size on Windows when display scaling is above 100%.
- Keep Copy, Export and the Port ID buttons in view when the window is small or a result
  is long.
- PiNT Tap was tested with made-up packets and two short live runs on a network with no AV
  equipment. It has not yet met real Dante devices. See the
  [release notes](docs/release-notes-1.9.0.md) and [field guide](docs/tap/README.md).

## What's new in 1.8.7

- Show DHCP options 44, 66, 67 and 150, which were missing from IP Info & DHCP.
- Keep the switch's own port name when a port also has a description, and show both.
- Show the hardware model and native VLAN from CDP. Ignore UDLD, VTP and DTP frames.
- Show SNMP MAC addresses correctly, and show unavailable Monitor counters as unknown.
- Report an unreachable network in Port Scanner, keep mDNS devices already found if a
  query fails, and discard results from a scan running during Clear Session.
- Add DMG downloads for Mac and 25 offline regressions. See the
  [release notes](docs/release-notes-1.8.7.md) for details and limits.

## What's new in 1.6.0

- Validate SNMP replies against the host, request, version, community and OID;
  report incomplete walks and preserve partial results with a warning.
- Send mDNS queries through the selected adapter, close sockets on failure,
  report query errors and handle service records across DNS response sections.
- Refresh automatically detected ARP subnets when changing adapters and prevent
  stale monitor callbacks from restarting old polling loops.
- Report TCP socket failures, validate timeout/port inputs, protect CSV exports
  from spreadsheet formula interpretation and fix Unicode table sorting.
- Add 16 offline regressions. See the
  [review and verification record](docs/stability-review-2026-10-25.md) and
  [release notes](docs/release-notes-1.6.0.md) for evidence and limitations.

## What's new in 1.6 Beta 2

- Fix SNMP OID decoding, malformed responses and WALK boundaries; handle empty LLDP descriptions.
- Start DHCP capture before sending requests, match replies to the client, and retain complete option lists.
- Keep Port Monitor on the selected adapter and allow switching back to Auto-detect.
- Report TCP hostname failures, recover scan controls, close sockets reliably, and preserve result labels.
- Keep discovered spreadsheet values as literal text, handle control characters, and export mDNS CSV as UTF-8 with save-error feedback.
- Add 30 offline regression tests. Hardware acceptance and signing requirements remain unchanged.

## What's new in 1.6 Beta 1

- Fix CDP management IPv4 parsing, honor SNMP v1/v2c selection, and reject malformed OIDs.
- Resolve mDNS proxy records using the service target's advertised address.
- Read the selected adapter through Windows CIM or macOS SystemConfiguration;
  distinguish unavailable DHCP details from DHCP being disabled.
- Refresh shared typography, colors, navigation, connection cards, and sortable tables.
- Save timeouts and monitor settings in the user's PiNT configuration directory.
- Include `psutil` in clean installations, and run offline regressions before packaging.

### Run from source

Use Python 3.11 or later with Tk support. Create and activate a virtual environment
(`python3 -m venv .venv` on macOS, `py -3.11 -m venv .venv` on Windows), then run:

```sh
python -m pip install -r requirements.txt
python pint.py
```

Source launches can use an installed iPerf3 or **Advanced → Choose iPerf3**.
For a **LAN speed test**, start a PiNT Flow server on another computer. Open **PiNT Flow → Speed test**, check the adapter and choose **Find servers**. Select a server or enter its IPv4 address manually. Check the port and choose **Start speed test**. Upload and download run for 10 seconds each and can briefly slow other traffic. Use **Stop** at any time. The [short guide](docs/flow/README.md) covers discovery, limited tests and offline checks.

Preferences are saved as you change them, to
`~/Library/Application Support/PiNT/settings.json` on macOS or
`%APPDATA%/PiNT/settings.json` on Windows. Scan results remain session-only.

### Try Port ID without a switch

Run `python scripts/port_sample.py` in the development environment. Select
a case at the top, then press **SSH** or **Telnet**. The sample uses the
real Port ID and Settings pages with a fictional switch and temporary
settings. Changing case resets the terminal choice. The four example cases
simulate launches. The older-copy case copies the sample IP to your clipboard.
On a supported computer, choose **My installed copy** to open your own PiNT
Terminal when you press a button. Leave the sample address unconnected.
The sample never starts a system client, scan or browser.

### Test and build

For synthetic Desktop regressions run `python -I -B scripts/check_desktop_offline.py`.
This installs the offline guard before test imports and excludes platform
integration checks. Use this command and the memory-only Flow command for
offline review. General test discovery has a wider scope.

For the [memory-only Flow checks](docs/flow/README.md#offline-checks), use `python -I -B scripts/check_flow_memory.py` in the provisioned environment. This command does not launch Desktop. The wider suite below can run loopback tests.

```sh
python -m unittest discover -s tests -v
```

Tests use packet fixtures, mocked sockets and simulated GitHub responses.
They do not scan your network or download releases.
The [Flow field guide and handover](docs/flow/README.md) includes the optional
loopback checks, supported formats and remaining physical tests.

For release builds, start with a clean Python 3.14.11 environment on the target system.
Use the standard build with Tk. Install Rust and Perl. macOS needs the Xcode Command Line
Tools. On Windows use an x64 Visual Studio developer prompt with native Perl.
Before installing the remaining dependencies, run:

```sh
python scripts/build_cryptography.py
python -m pip install -r requirements.txt
python -m pip check
```

The first command builds cryptography 50.0.2 with a private static copy of OpenSSL 3.5.10
from a SHA-256 checked archive. The release Python supplies its own copy of the same LTS
version. Review both pins and the minimum patch and support date in
[`scripts/check_tls.py`](scripts/check_tls.py) against the [OpenSSL release list](https://openssl-library.org/source/)
when refreshing the build. The checks run at build time. Installed apps do not expire.

Windows needs an x64 Cygwin toolchain with gcc-core, cygwin-devel, make,
binutils, tar and gzip. Set `CYGWIN_ROOT` to its installation directory.
The engine build downloads and verifies pinned archives or reuses them from
`build/engine-cache`.

```sh
python scripts/build_iperf.py

# Windows: dist/pint.exe
python -m PyInstaller --noconfirm pint.spec
python scripts/check_tls.py dist/pint.exe

# macOS: dist/PiNT.app (architecture follows the build Python)
python -m PyInstaller --noconfirm pint-macos.spec
codesign --verify --deep --strict dist/PiNT.app
python scripts/check_tls.py dist/PiNT.app/Contents/MacOS/PiNT
bash scripts/make_dmg.sh dist/PiNT.app dist/PiNT.dmg
```

If `codesign` reports Finder metadata in a synced workspace, stage the macOS build
outside it, for example with `--distpath /tmp/pint-dist --workpath /tmp/pint-build`,
and transfer the verified app as a ZIP preserving symlinks.

macOS builders can supply `PINT_CODESIGN_IDENTITY` for their Apple Developer ID;
notarization is a separate release step. Build jobs produce artifacts on pull
requests and pushes to main; these are not automatically published releases.
For each stable release, keep the version in `updater.py`, `version_info.txt`
and `pint-macos.spec` in sync. Use tag `vX.Y.Z` and upload
`PiNT-X.Y.Z-windows-x64.exe`, `PiNT-X.Y.Z-macos-arm64.zip` and
`PiNT-X.Y.Z-macos-x64.zip`. Add the matching `.dmg` for each Mac as the manual
download. Include `PiNT-Desktop-engine-notices.zip` and
`cygwin-3.6.12-1-src.tar.xz` from the matching `pint-windows-engine-source`
artifact alongside the Windows EXE. See [third-party notices](THIRD_PARTY.md).
Include these files in the checksums. Confirm GitHub reports each asset as uploaded
with a size and SHA-256 digest. The updater requires those fields and the
exact package names. Retain `SHA256SUMS.txt` for manual checks.
See [PROJECT_STATE.md](PROJECT_STATE.md) for this implementation's verified status
and remaining acceptance checks.

---

## 🗂️ Project Structure

```
PiNT-Desktop/
├── pint.py               # Main application entry point & orchestrator
├── pint.spec             # Windows PyInstaller build spec
├── pint-macos.spec       # macOS app build spec
├── app_settings.py       # Persistent user preferences
├── updater.py            # Stable release checks and verified downloads
├── tests/                # Offline regression tests
├── session.py            # Session state manager (cross-cutting)
├── exporter.py           # Excel and CSV exports
├── version_info.txt      # Windows EXE version metadata
├── requirements.txt
├── logo.png              # Taskbar / window icon
├── logo.ico
├── PiNT_InAppLogo.png    # About PiNT logo
├── icons/                # Sidebar icons used up to 1.9.1 (PNG, 24x24)
│   ├── PortID.png
│   ├── mDNS.png
│   ├── IP_Info.png
│   ├── Monitor.png
│   ├── Export.png
│   ├── settings.png
│   ├── About.png
│   ├── ARP.png
│   ├── PortScanner.png
│   ├── SNMP.png
│   └── Tap.png
├── network/              # Network scanners, parsers and queries
│   ├── __init__.py
│   ├── scanner.py            # LLDP/CDP/FDP packet capture
│   ├── lldp_parser.py        # LLDP protocol parser
│   ├── cdp_parser.py         # CDP protocol parser
│   ├── fdp_parser.py         # Foundry announcements and hold time
│   ├── mdns_scanner.py       # mDNS / Bonjour discovery; IPs read from packet source
│   ├── av/                   # Flow AV v1 reference, profiles, supervision and fixtures
│   ├── flow_av_job.py        # Approved AV client and adapter monitoring
│   ├── flow_av_report.py     # AV validation, working budgets and summaries
│   ├── flow_av_records.py    # AV session and workbook records
│   ├── flow_discovery.py     # PiNT Flow server discovery on the selected IPv4 adapter
│   ├── tap_packets.py        # IGMP, PTP and Dante packet reading and building
│   ├── tap_state.py          # PiNT Tap results and fault rules
│   ├── tap_listener.py       # PiNT Tap capture on the selected adapter
│   ├── tap_sdp.py            # Descriptions of announced streams
│   ├── tap_streams.py        # Stream counts, lost packets and results
│   ├── tap_checks.py         # Timed checks of one stream or the whole port
│   ├── tap_qos.py            # DSCP counts and intervals
│   ├── tap_incidents.py      # Marked events and observation windows
│   ├── tap_snapshots.py      # Local comparison and redacted reports
│   ├── adapters.py           # Current adapters, and sockets on the chosen one
│   ├── arp_listener.py       # Explicit passive ARP capture on one adapter
│   ├── arp_events.py         # ARP decoding, bounded observations and redaction
│   ├── arp_scanner.py        # ARP subnet sweep
│   ├── port_scanner.py       # TCP connect port scanner
│   ├── snmp_query.py         # SNMP v1/v2c GET & WALK (raw UDP, no dependencies)
│   ├── platform_info.py      # Windows CIM / macOS SystemConfiguration
│   ├── capture.py            # Capture setup error messages
│   └── ip_info.py            # Selected-adapter IP & DHCP gathering
└── gui/                  # GUI panels and shared widget helpers
    ├── __init__.py
    ├── theme.py              # Centralised colours, fonts and ttk dark styling
    ├── widgets.py            # Shared widget helpers (tabs, buttons, progress line, results tree, copy)
    ├── draw.py               # Icons and shapes drawn by PiNT
    ├── motion.py             # Timing shared by every animation
    ├── native.py             # Title bar colour and the system's animation setting
    ├── rail.py               # Sidebar navigation
    ├── link_map.py           # Port ID's cable diagram
    ├── history.py            # History strips in Monitor and PiNT Tap
    ├── scale_manager.py      # Screen resolution detection and CTk scaling
    ├── interface_picker.py   # Network adapter selection dialog
    ├── port_tab.py           # Port ID tab (LLDP/CDP/FDP + card grid + quick launch)
    ├── mdns_tab.py           # mDNS browser tab
    ├── ip_tab.py             # IP Info & DHCP tab
    ├── monitor_tab.py        # Port Monitor tab (link speed, packet drops)
    ├── flow_av.py            # AV video path setup, consent and reports
    ├── flow_tab.py           # PiNT Flow client, temporary server and results
    ├── tap_tab.py            # PiNT Tap results, stream controls, priority and incidents
    ├── tap_compare.py        # Local Tap observations and comparison controls
    ├── listener_tab.py       # Passive ARP views and redacted CSV preview
    ├── arp_tab.py            # ARP Scanner tab
    ├── portscan_tab.py       # Port Scanner tab
    ├── snmp_tab.py           # SNMP Query tab
    ├── export_tab.py         # Session export tab
    ├── updates.py            # Update controls and download progress
    └── settings_tab.py       # Settings panel
```

---

## 🔖 Versions

| Version | Description |
|---------|-------------|
| v0.1    | Initial release, LLDP support |
| v0.2    | Added CDP support, refactored codebase |
| v0.3    | mDNS / Bonjour browser tab |
| v0.3.1  | CSV export, IP resolve button, Simple/Full view toggle |
| v0.3.2  | Windows mDNS service discovery fix, About dialog |
| v0.4    | Extended IP & DHCP tab |
| v0.5    | Session-scoped export to XLS |
| v0.5.1  | Improved About dialog with clickable links |
| v0.5.2  | Multi-vendor LLDP parser rework (Ruckus, UniFi, TP-Link) |
| v0.5.3  | XLS column auto-fit, tab descriptions |
| v0.6    | GUI refactored into gui/ package; network adapter picker; quick launch SSH/Telnet/HTTP/HTTPS |
| v0.7    | Port Monitor tab: link speed/duplex, dropped packet counter; EXE publisher metadata; Change adapter button fix |
| v1.0    | Full GUI overhaul: sidebar navigation, branded in-app logo, progress bars on scans, Settings panel, About panel, larger window |
| v1.1    | CustomTkinter migration: resizable window, auto-scaling UI, dark themed components, Port ID card grid, polished monitor and about panels |
| v1.2    | ARP Scanner, Port Scanner and SNMP Query tabs; dependency-free SNMP v1/v2c engine; unified cyan icon tinting |
| v1.3    | Internal code refactor: centralised theme tokens, shared widget helpers in `gui/widgets.py`, scanners grouped into a `network/` package |
| v1.4    | ARP tab XLSX export for PiNT Live: flat IP / MAC / Hostname workbook in the schema PiNT Live's *Load ARP List…* sidebar consumes |
| **[v2.1.3](docs/release-notes-2.1.3.md)** | Signed and notarised Mac downloads |
| **[v2.1.2](docs/release-notes-2.1.2.md)** | Correct result when you stop an iPerf3 test on a Mac |
| **[v2.1.1](docs/release-notes-2.1.1.md)** | Fixes from a full review: Port ID capture, damaged announcements and several addresses, Listener storms and duplicates, Tap clock results, SNMP WALK limits and Windows terminals |
| **[v2.1.0](docs/release-notes-2.1.0.md)** | Passive traffic graphs and suspected storm diagnostics in PiNT Listener |
| **[v2.0.9](docs/release-notes-2.0.9.md)** | PiNT Listener for passive ARP diagnostics and safer discovery results |
| **[v2.0.8](docs/release-notes-2.0.8.md)** | Foundry Discovery Protocol in Port ID |
| **[v2.0.7](docs/release-notes-2.0.7.md)** | Open SSH and Telnet in PiNT Terminal or remember a system client |
| **[v2.0.6](docs/release-notes-2.0.6.md)** | More reliable device discovery, Excel exports, Tap comparisons and Flow reports |
| **[v2.0.5](docs/release-notes-2.0.5.md)** | Stop stalled LAN speed tests and keep valid results on slower links |
| **[v2.0.4](docs/release-notes-2.0.4.md)** | AV video path checks, DM-NVX-363 bitrate guidance and shared AV reports |
| **[v2.0.3](docs/release-notes-2.0.3.md)** | PiNT Tap priority history, passive watch, dropout evidence and local port comparisons |
| **[v2.0.2](docs/release-notes-2.0.2.md)** | Update both OpenSSL libraries, clear the Intel Mac warning and check TLS in every package |
| **[v2.0.1](docs/release-notes-2.0.1.md)** | Safer multicast joins, VLAN selection, stream interruption and packet loss fixes, separate Flow and Tap measurements, and scrollbar fixes |
| **[v2.0.0](docs/release-notes-2.0.0.md)** | New design for every page, with modern animations; PiNT Tap lists and checks streams and counts lost clock messages; link history in Monitor; safe with hardware addresses that macOS 27 hides; 93 new tests |
| **[v1.9.1](docs/release-notes-1.9.1.md)** | Fixes from a full review: scans stay on the chosen adapter with its current details; PiNT Tap checks each VLAN separately; iPerf3 stop, Monitor, SNMP preset, mDNS CSV and layout fixes; 75 new tests |
| **[v1.9.0](docs/release-notes-1.9.0.md)** | PiNT Tap for Dante and AES67 networks: IGMP querier, PTP clock leaders, Dante devices and multicast filtering; blank pages fixed on Mac; window size fixed on Windows; buttons kept in view in small windows; 103 new tests |
| **[v1.8.7](docs/release-notes-1.8.7.md)** | Port ID, DHCP, CDP, SNMP, Monitor, Port Scanner, mDNS and session fixes; Mac DMG downloads; 25 new regression tests |
| **[v1.8.6](docs/flow/README.md)** | Flow server discovery, single-screen test setup and separate upload and download results |
| **[v1.8.5](docs/flow/README.md)** | Native PiNT Flow LAN speed test, limited diagnostics and offline simulation |
| **[v1.8.0](docs/release-notes-1.8.0.md)** | PiNT Flow client, temporary server, adapter checks and session exports |
| v1.8.0-beta.1 | First preview of PiNT Flow in Diagnose |
| **v1.7.1** | Updated app icon and About artwork |
| **v1.7.0** | In-app stable release checks and verified downloads |
| v1.6.0 | SNMP response validation, mDNS adapter selection, monitor lifecycle, CSV export and scan failure fixes; 16 new regression tests |
| v1.5 | Previous stable: mDNS IP read directly from packet source address; removes active resolve step and adds GitHub Actions Windows EXE build |
| v1.6 Beta 2 | Previous beta: protocol, DHCP, adapter, TCP scan and export bug fixes; 30 new regression tests |
| v1.6 Beta 1 | Previous beta - refreshed desktop UI, native macOS packages for Apple Silicon and Intel, Windows adapter improvements, saved settings, and CDP/SNMP/mDNS fixes |

---

## 🛠️ Built With

- Python
- Scapy
- CustomTkinter
- Pillow
- openpyxl
- PyInstaller 

---

## 📋 Roadmap

- [x] **v0.1** - LLDP support
- [x] **v0.2** - CDP support
- [x] **v0.3** - mDNS tab with Bonjour-style browser
- [x] **v0.3.1** - CSV export, IP resolve button, Simple/Full view toggle
- [x] **v0.3.2** - Windows mDNS service discovery fix, About dialog
- [x] **v0.4** - Extended IP & DHCP tab with colour-coded scope options
- [x] **v0.5** - Session-scoped XLS export with Port Scans, IP Snapshots and mDNS sheets
- [x] **v0.5.1** - Improved About dialog with clickable email and GitHub links
- [x] **v0.5.2** - Multi-vendor LLDP parser rework with proper TLV parsing for Ruckus, UniFi, TP-Link and any IEEE 802.1AB compliant switch
- [x] **v0.5.3** - XLS column auto-fit, tab descriptions added for each tab
- [x] **v0.6** - GUI refactored into `gui/` package (one file per tab); network adapter picker on launch with recommended highlighting; quick launch buttons for SSH/Telnet (PuTTY) and HTTP/HTTPS once a management IP is detected
- [x] **v0.7** - Port Monitor tab: negotiated link speed and duplex, live dropped/errored packet counter (basic cable-test feedback); EXE publisher metadata (Pi Network Tools); Change adapter button now always shows the picker
- [x] **v1.0** - Full GUI overhaul: sidebar navigation replaces tab bar; branded in-app logo with aspect-ratio scaling; animated progress bars on Port ID and mDNS scans; Settings panel for scan timeouts and monitor poll interval; About panel inline; larger 1380x960 window
- [x] **v1.1** - CustomTkinter migration: auto-scaling UI based on screen resolution; resizable window (min 900x640); Port ID tab redesigned with live info card grid; dark-themed Treeview and scrollbars; centralised theme and scale manager modules; polished Monitor, About and sidebar panels throughout
- [x] **v1.2** - ARP Scanner tab (subnet sweep, IP/MAC/hostname); Port Scanner tab (TCP connect scan with Top 20/100/Web presets and custom range); SNMP Query tab (GET and WALK, v1/v2c, dependency-free raw UDP implementation); unified cyan icon tinting across all sidebar icons
- [x] **v1.3** - Internal code refactor for maintainability: every hardcoded colour pulled into `gui/theme.py`; new `gui/widgets.py` with shared helpers (`description`, `primary_button`, `secondary_button`, `scan_progressbar`, `results_tree`, `copy_to_clipboard`) collapsing ~280 lines of per-tab boilerplate; all 8 scanner/parser/query modules grouped into a `network/` package
- [x] **v1.4** - ARP tab gains a one-click XLSX export: flat single-sheet workbook with `IP Address`, `MAC Address` and `Hostname` columns, ready to drop into PiNT Live's *Load ARP List…* sidebar to enrich per-switch port documentation; default filename derived from the scanned subnet and date
- [x] **v1.5** - mDNS IP detection now passive: sender's unicast IP is read directly from the IP layer of each mDNS response packet (`pkt[IP].src`), removing the need for active queries, hostname resolution chains, or the separate Resolve IPs button; GitHub Actions workflow added for automated Windows EXE builds
- [x] **v1.6 Beta 1** - refreshed desktop UI, native macOS packages, platform-aware adapter details, saved settings, and CDP/SNMP/mDNS fixes
- [x] **v1.6.0**: stability review and repairs; stable publication approved with the documented platform limitations
- [x] **v1.7.0** adds manual and opt-in launch checks, release notes and verified downloads
- [x] **v1.8.0** adds iPerf3 testing under Diagnose → PiNT Flow
- [x] **v1.8.7** fixes nine bugs in port, DHCP, SNMP and scan results, and adds Mac DMG downloads
- [x] **v1.9.0** adds PiNT Tap for Dante and AES67 networks under Diagnose → PiNT Tap, and fixes blank pages on Mac, the window size on Windows and buttons hidden in small windows
- [x] **v1.9.1** fixes the faults found in a full review of 1.9.0, mainly in how scans use adapters and how PiNT Tap treats VLANs
- [x] **v2.0.0** redesigns every page with modern animations, and adds stream checks and clock delivery to PiNT Tap
- [x] **v2.0.1** fixes multicast group handling, stream and clock measurements, overlapping speed tests and scrollbar dragging
- [x] **v2.0.2** updates OpenSSL and checks the packaged TLS libraries on Windows and both Macs
- [x] **v2.0.4** adds AV video path tests to PiNT Flow and labels overlapping PiNT Tap observations
- [x] **v2.0.3** adds priority history, a passive watch, dropout evidence and soundcheck comparisons to PiNT Tap
- [x] **v2.0.5** updates the bundled Flow client to enforce Stop and time limits and accept delayed results
- [x] **v2.0.6** fixes discovery, exports, Tap evidence and Flow source selection and reporting
- [x] **v2.0.7** opens PiNT Terminal from Port ID and remembers the system client option
- [x] **v2.0.8** adds FDP to Port ID. Physical switches and live capture in the packaged apps remain untested.
- [x] **[v2.0.9 PiNT Listener](docs/listener.md)** adds passive ARP listening and possible duplicate address warnings.
- [x] **[v2.1.0 PiNT Listener](docs/listener.md)** adds passive traffic graphs and configurable suspected storm alerts.
- [x] **[v2.1.1](docs/release-notes-2.1.1.md)** fixes Port ID, Listener, Tap, SNMP, Flow hold and Windows terminal faults found in a full review.
- [x] **[v2.1.2](docs/release-notes-2.1.2.md)** lists a stopped iPerf3 test correctly on a Mac.
- [x] **[v2.1.3](docs/release-notes-2.1.3.md)** adds Developer ID signing and notarisation for Mac releases.
- [ ] **[Further neighbour evidence](docs/port-id.md#future-coverage)** for review only. Assess LLDP-MED, then EDP and SONMP/TDP.
- [ ] **Further platform acceptance**: physical network testing, Intel hardware, manual Mac ZIP launch and preference persistence

---

## Contributing

PiNT is an actively developed, open-source toolkit for network engineers.
Your feedback helps us improve reliability and check Desktop on real equipment.

[Report a bug, share a field result or suggest an improvement](https://github.com/ReeceRRG12/PiNT-Desktop/issues).

- For a bug, include the Desktop version, operating system, device model,
  steps to reproduce, what you expected and what happened.
- For a field test, add the date, firmware version, protocol, what you
  checked and any limits. Tell us what worked as well as what went wrong.

Issues are public. Share a sanitised summary. Leave out secrets, credentials,
client names, network identifiers, sensitive logs and raw captures.

For a suspected vulnerability, use the contact below to ask how to report
it privately. Keep sensitive details out of public issues.

## 📬 Contact

Got questions or feedback? Reach out at **reece@pinetworktools.com**

---

*Built as a Python learning project, vibe coded with Claude* 🍺


*Fully open source, built with ❤️ for the networking community*

[Buy me a PiNT](https://ko-fi.com/pinetworktools)
