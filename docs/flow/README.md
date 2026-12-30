# PiNT Flow in Desktop

Field guide for **PiNT Desktop 2.0.6**. Open **PiNT Flow** under **Speed & AV** in the sidebar, or press **Command-Shift-F** on macOS or **Ctrl-Shift-F** on Windows. **Speed test** opens first.

Finish or stop **Check stream**, **Watch 2 min** or **List streams** (list arriving streams) in PiNT Tap before starting a Flow test or server. Wait for any multicast leave to finish. The same exclusion applies when Flow starts first. Tap can still listen for clocks, announcements and devices.

## AV video path

Choose **Speed & AV → PiNT Flow → AV video path**. Desktop acts as the client at either end of the proposed path. It needs no local standalone Flow app. **Desktop AV verification is offline only.** A live test measures one synthetic unicast stream under the test conditions. It cannot certify codecs, picture quality, multicast delivery, IGMP or switch queues.

### Try an example offline

Leave **Simulation** selected and choose **Loss from 700 Mbps**. Select **Review load**, confirm the in-memory example and choose **Run example**. This sends no traffic. The [shared example](../../network/av/v1/examples/edge-result.json) loses 58 packets during each 700 Mbps probe. At 600 Mbps the 30-second confirmation delivers 600 Mbps with zero loss and 0.1 ms jitter. With 15% reserve and 5% AV allowance the working budget is **485 Mbps**. Adaptive 1080p60 fits. UHD30 needs 517 Mbps.

### Set up an authorised test

1. Put a laptop at each proposed endpoint. Use direct unicast IPv4 addresses without translation, an unambiguous route and an MTU of at least 1,228 bytes. Both computers need compatible iPerf3 engines. The reference uses 3.22.2.
2. On the other computer choose **AV video path → Live peer** in a Flow build supporting [AV v1 supervision](../../network/av/v1/README.md#peers). An ordinary iPerf3 listener cannot provide continuous receiver feedback. Restrict access to the approved pair. The defaults are TCP 5212 for supervision and TCP plus UDP 5201 for iPerf3. The invitation protects the control session only.
3. In Desktop select the adapter in the header and choose **Live · paired peer**. Check **Source IPv4**, **Peer IPv4** and both ports. Set **This laptop** to the actual location. Match the profile, bitrate, mode, direction and UDP ceiling on both computers, with opposite laptop locations. For **Encoder → decoder**, Desktop uploads at the encoder end or receives a reverse iPerf3 download at the decoder end. **Decoder → encoder** is a separate diagnostic and gives no forward recommendation.
4. Both operators must review the load and duration. The peer operator confirms isolation or a maintenance window and selects **Start live peer**. Paste the private, single-use invitation in Desktop within two minutes. Choose **Review load**, confirm the isolated network or maintenance window for this run and select **Start AV test**. A plan mismatch blocks measurement. Changes require fresh approval.
5. Use **Stop** at either end. Desktop cancels on adapter changes, loss of the selected link, address or route, interrupted monitoring, session clear or exit. No automatic reconnect or TCP measurement fallback occurs. Address checks cannot establish every physical hop.

### Choose the budget and read the result

- For a [DM-NVX-363 pair](../../network/av/v1/README.md#device-evidence), fixed mode allows 200 to 950 Mbps. Below 350 Mbps, 4K60 may go black. Adaptive sets a rate by input format. Budget 400 Mbps for 1080p60, 517 for UHD30, 750 for UHD60 and 782 for DCI 4K60. Variable mode budgets the 750 Mbps peak. **Custom bitrate** accepts 1 to 950 Mbps and gives no device recommendation.
- **Quick profile check** probes the rate needed for the standard Flow reserve at 99% delivery, limited by the ceiling. **Stepped search** tries 100 Mbps increments and the exact ceiling. Probes last five seconds. The first non-clean probe ends the climb. A borderline result is repeated once and still counts. Desktop confirms the highest clean request for 30 seconds. A failed or borderline confirmation can fall back once to the preceding clean candidate.
- The ceiling is 1 to 940 Mbps of UDP payload. One paced stream uses 1,200-byte UDP payloads. At 940 Mbps, tagged IPv4 Ethernet carries an estimated 995 Mbps on the wire. Allow up to 15 trials, 175 seconds of load and 240 seconds overall. Two consecutive receiver seconds with at least 1% loss or no delivery trigger a stop. Excessive pacing, broken supervision or two seconds without feedback also end the run.
- **Details** shows requested and achieved sender rates, receiver throughput, loss, jitter, worst interval and reasons for exclusions. A clean result requires at least 99% sent and received overall, 95% received per full interval, zero packet loss and jitter at most 1 ms. Missing or contradictory evidence and a sender shortfall are inconclusive. A clean ceiling leaves the path limit unknown.
- The confirmed payload is the lowest request, sender rate or receiver rate across the clean probe and confirmation at that rate. Desktop rounds down `payload × (100 − reserve %) / 105` for the working bitrate. **Headroom** accepts 0 to 90%, default 15%. The extra 5% AV allowance is separate from Ethernet overhead. Changing headroom affects the Desktop recommendation only. Use search if the standard quick probe cannot demonstrate the desired reserve. Budgets below 200 Mbps yield no NVX setting.

### Keep the evidence

**AV reports** holds up to 100 results in memory. Use **Import JSON** for a shared [`pint.av.result/1` report](../../network/av/v1/result.schema.json) up to 256 KiB. Imports are read-only and their origin is unverified. **Save AV JSON** preserves the original report and Flow's 15% reserve. **Copy for IT**, **Save text** and **Export → Export XLSX** include the selected Desktop budget. The workbook adds a separate **AV video path** sheet. Live JSON, text and workbooks include addresses. Save before clearing or quitting.

[PiNT Tap](../tap/README.md) marks listening periods overlapping a local live test, including setup and teardown. Repeat those observations under normal show conditions. Only overlapping snapshots use `pint.desktop.tap/2`. Earlier snapshots remain readable. Simulations produce no overlap label.

## LAN speed test

1. On the other computer open **PiNT Flow → Server → LAN speed test**. Choose the LAN address and start the server.
2. On the **Speed test** screen, check the adapter and local IPv4 address. If the adapter has several addresses, choose one. Select **Find servers**, then **Choose** beside the server you recognise. You can also enter its IPv4 address and port directly.
3. Check the server address, port and mode. **Start speed test** runs one TCP stream for 10 seconds of upload followed by 10 seconds of download. The test uses available bandwidth and can briefly slow other traffic. Choose **Stop** at any time.
4. **Results** shows the receiver rate in Mbps for each direction. On slower links the last data can take up to three extra seconds to arrive. The rate includes that time. Both computers and the network between them can affect the result. Use **View details** for the underlying report or **Export** for file options.

For a short diagnostic, select **Limited test** on the server. Choosing an advertised limited server shows the limit field. For manual setup select **Use limited test**. Choose a whole number from 1 to 100 Mbps within the server limit, then **Start limited test**. The default is 1 Mbps for two seconds each way. A capped result cannot establish maximum link speed.

### Finding a server

**Find servers** browses for `_pint-flow._tcp.local.` over IPv4 mDNS on the selected adapter for about four seconds. **Cancel search** stops it. Discovery does not open a TCP connection or take the server's test slot. Choosing a server fills the address and advertised TCP port. Only Start initiates a test. Setup expires after two minutes.

Use a waiting server with discovery enabled, such as the Flow 0.5 implementation. Flow 0.4 does not advertise. If multicast is blocked, the server is on a different VLAN or the list is empty, check the server screen and enter its IPv4 and port manually. If a server has already accepted a test, start it again. Limited servers must allow at least 1 Mbps and two seconds per direction to appear in Desktop.

Test only with a computer you control on a trusted network. The default port is TCP 5202 and the client cannot verify the server's identity. Select the same mode on both computers. Desktop does not retry or switch to **iPerf3** automatically. Both ends need a build with LAN speed test support. Desktop includes the Flow 0.6.7 client. It closes a stalled connection on **Stop** or timeout. For a source installation, install the wheel listed in [requirements.txt](../../requirements.txt).

The [server picker](discovery.png) and [speed results](speed-results.png) show Desktop 2.0.0 on macOS. All the pictures in this guide use fictional adapters, servers and rates.

PiNT's animations stop while a speed test runs, so that they cannot affect the result. The line under the tabs then shows how far the test has got.

## Offline checks

**Run simulation** is a fixed example in memory. It measures no network speed.

Set `PINT_FLOW_OFFLINE=1` before opening Desktop to disable Flow discovery, live tests, probes, route checks and listeners. Any value except `0`, `false`, `no`, `off` or blank counts, with or without spaces around it. The setting applies to Flow only. Other Desktop tools and the updater have their own behaviour.

To check the client without opening Desktop, use the provisioned Python environment with the versions in `requirements.txt`. From the Desktop root run the following.

```sh
python -I -B scripts/check_flow_memory.py
```

The script sets the Flow offline hold and rejects audited Python socket, resolver and child process operations. It runs Flow 0.6.7 in memory and checks that **Stop** and time limits end a stalled connection. It also checks AV v1 examples, a simulated peer, fictional adapter details, DNS-SD records in a zeroconf cache, headless controls, history and exports. Physical connections, packaged permissions and window rendering need separate checks.

## Import and review

**Flow 0.4 files.** Import a standalone Flow 0.4 JSON result in **Results**. Choose **Export → Native Flow JSON** to preserve the original evidence, including receiver windows, timing uncertainty and any load limits. The [offline example](../../tests/fixtures/flow-04-offline-example.json) is a simulation. Its requested cap is 1 Mbps per direction. The receiver counted 250,000 upload bytes and 248,750 download bytes. These figures describe an in-memory simulation and tell you nothing about available network capacity. Imported settings cannot start a test.

[Client](client.png) · [Path review](review.png) · [Live interval](running.png) · [Server](server.png) · [Results](results.png)

## Five minutes in the field with iPerf3

1. **0:00, choose the path.** Select the adapter in Desktop and press **Return** to confirm. For Wi-Fi on Mac, choose Wi-Fi and check the selected source. Avoid live tests on a Mac affected by unresolved connectivity problems. For a wired test, use **Port ID** for a fresh LLDP, CDP or FDP observation and **IP & DHCP** for a snapshot. FDP can be forwarded. Confirm the advertised port separately. Desktop drops the association at the earlier of the FDP deadline or its normal freshness limit. Desktop 2.0.7 rejects imports containing FDP port evidence. Check **Monitor** for link speed, duplex and drops if needed. Let competing scans finish for a quieter baseline.
2. **1:00, prepare the peer.** On an authorised second laptop, open **PiNT Flow → Server** and select its wired LAN address and port. Choose **iPerf3** and **Timed** in standalone Flow 0.4 or **iPerf3 server → Successive tests** in PiNT Desktop. Press **Start server** and wait for **Ready**. Alternatively, enable an authorised PiNT Hardware listener locally and read its wired test address, port and remaining time. Keep the management hotspot separate. For Wi-Fi testing put the client on the Wi-Fi under test and leave the server wired.
3. **2:00, review.** In **PiNT Flow → iPerf3 client**, enter the peer's IP or hostname and separate port, usually 5201. Enter IPv6 without brackets, with a local scope such as `fe80::2%en0` where required. Check the source and press **Start**. Pick the resolved destination. For Wi-Fi on Mac, **Device bind** should match the Wi-Fi adapter and **OS source** should match **Bind**. If they differ, cancel and check your selection. The review does not connect to the server.
4. **3:00, measure.** Press **Start test** only on the authorised path. Quick Test opens two sequential sessions, five seconds of uncapped TCP upload followed by five seconds of reverse download, one stream each. It can occupy available capacity. For a one-off listener choose one direction. **Advanced** supports 1 to 60 seconds, 1 to 8 streams, a reporting interval from 0.25 to 10 seconds within the duration and UDP at 0.01 to 1,000 Mbps total. UDP starts at 1 Mbps, divided across streams. Unsupported options are rejected before load. Use **Stop** at any time.
5. **4:00, save and stop.** Check each direction's actual duration, role, bytes, path and link warnings. Use **View details**, **Copy summary**, or **Export → Session workbook → Export XLSX**. On the server press **Stop server** and confirm **Stopped**. Export before clearing or quitting. If only upload completed, re-enable the listener, choose **Retry missing** and review the new test. **Run again** restores local settings. Both actions require Start and create a separate run.

The PiNT Desktop server stops after five minutes even when busy. Sleep counts towards expiry. Changing adapter, losing the bound address, clearing the session or quitting also stops it. An active banner leads back from other tools. Stock listeners allow any reachable client without pairing. TCP control and data use the selected port. UDP tests also need UDP data on that port. The app leaves firewall policy alone. Use **Copy client example** for a stock command, replacing the interface scope on the client if indicated. Listener observations stay separate from client results.

## Reading the evidence

- **Use one UDP stream with a Windows server.** In Windows loopback tests the bundled iPerf3 3.22.2 server stalled with two UDP streams, including reverse mode. One stream worked. Desktop warns when you choose parallel UDP. It keeps the requested stream count and never retries automatically. If the test times out, check the listener and set **Advanced → Streams** to **1** before retrying. Quick Test uses TCP.
- On macOS the bundled client binds both the source address and the selected device. Desktop checks the OS route through that device before and during each direction and again at the end. A missing route or a different source blocks the test. This leaves the Mac's default route unchanged. Other platforms and local engines without `--bind-dev` use the ordinary route check.
- **Verified** means the selected adapter was up, the predicted OS source agreed with the bind, and iPerf3 reported matching socket addresses with no observed path change. This checks local evidence only. A matching address cannot prove every hop or exclude a brief reconnection between samples.
- If the selected adapter has no usable address, change adapter or explicitly choose **Use OS route**. OS-routed results are unverified and omit the selected adapter’s counters and switch details. Tests against the adapter’s own Ethernet or Wi-Fi address cannot verify a physical link. Use a second device for field measurements.
- Switch data requires a fresh Port ID observation on an explicit adapter with a MAC, unique address and observed continuity. It expires after 90 seconds or a sampling gap over five seconds. Link, adapter and counter discontinuities invalidate it. A counter reset or wrap makes affected deltas unavailable. Interface counters include other traffic. OS link rate, wireless PHY rate and measured application throughput are different quantities. Rates alone do not identify a fault.
- The receiver rate is eight times application bytes divided by actual measured seconds and 1,000,000. Sender estimates are labelled. Directions remain separate. The live plot uses only reported intervals. Final-only engines show elapsed progress and pending values. TCP retransmissions, UDP loss and jitter and interface drops are separate. Summaries show positive UDP loss below 0.01% as **<0.01%** and give the lost packet count when available.
- Results exist in memory. **Clear Session** stops active Flow work, discards its outstanding result and clears earlier session entries. It also invalidates Port ID association. The session holds at most 100 Flow records, 32 MiB of native documents and the latest 16 MiB of original leg output. Original output is limited to 4 MiB per leg. Desktop blocks new native tests when the document allowance is exhausted. If little space remains, a result can still exceed the limit. Export important results and clear the session before testing again.
- **Copy redacted** and **Redacted Flow CSV** retain labelled outcomes, protocol, durations, numeric measurements and link flags. They remove identifying addresses, adapter and switch details, host and wireless names, persistent IDs, times, free text, paths and raw evidence. CSV uses temporary row-group numbers. The mixed session workbook, ordinary copy, standard CSV, JSON and originals can identify devices. Raw iPerf3 data can contain system information and a session cookie.

## Launch and reproduce

From the Desktop root with Python 3.11+ and Tk, use an activated virtual environment. Run the first command during provisioning if needed. An offline deployment can provision from an approved local wheel directory with `--no-index --find-links`. A packaged app needs no separate Python installation.

```sh
python -m pip install -r requirements.txt
python pint.py
python -m unittest discover -s tests -v
```

Desktop packages include [iPerf3 3.22.2 and its notices](../../THIRD_PARTY.md). Under **Advanced** on Client or Server, **Choose iPerf3** selects a trusted alternative for both roles for this launch. **Use bundled** restores the packaged version. Source launches check standard locations including Homebrew, MacPorts and Windows Program Files under iperf3 or iperf. Only version and help are queried during detection. Desktop never downloads an engine at runtime. Capture privileges and Npcap are unnecessary for Flow sockets. Port ID still requires working capture. Without an engine the Results view, imports and exports work offline.

To reproduce the Mac checks, use a fresh temporary directory and an activated virtual environment. The local build used Python 3.14.4, CustomTkinter 6.0.0, psutil 7.2.2, openpyxl 3.1.5, jsonschema 4.17.3 and PyInstaller 6.22.3. The [build instructions](../../README.md#test-and-build) cover the toolchains and pinned archives.

```sh
T=$(mktemp -d)
python -m unittest discover -s tests -v
python scripts/build_iperf.py
PYINSTALLER_CONFIG_DIR="$T/cache" python -m PyInstaller --distpath "$T/dist" --workpath "$T/build" --noconfirm pint-macos.spec
ditto -c -k --sequesterRsrc --keepParent "$T/dist/PiNT.app" "$T/PiNT.zip"
ditto -x -k "$T/PiNT.zip" "$T/extracted"
codesign --verify --deep --strict "$T/extracted/PiNT.app"
ENGINE="$T/extracted/PiNT.app/Contents/Frameworks/engine/iperf3"
PINT_TEST_IPERF3="$ENGINE" PINT_TEST_FLOW_EXPORTS="$T" python -m unittest discover -s tests -v
```

Set `PINT_TEST_IPERF3` only to a trusted absolute executable path. The eleven opt-in tests allocate private loopback ports and stop their own processes. A single-stream UDP transfer must succeed on all platforms. The separate two-stream test checks for a completed measurement or, on the Cygwin 3.22.2 build only, the known timeout with a warning and no receiver measurement. The optional export directory must exist. The separate consumer check ran in the reference environment with bytecode writing disabled.

```sh
REF="/path/to/PiNT-Flow"
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$REF" "$REF/.venv/bin/python" -B -c 'from pathlib import Path; from flow.exchange import load; import sys; [load(p) for p in Path(sys.argv[1]).glob("*/native.json")]' "$T"
```

For the rendered check, a temporary Tk harness supplied lo0, empty preferences and an isolated instance of the documented standard listener. The equivalent listener command uses an unused loopback port, a unique instance and a short deadline. Wait for Ready, use that port in Desktop, then stop the temporary instance. No reference checkout is required in the field.

```sh
PYTHONPATH="$REF" XDG_RUNTIME_DIR="$T" "$REF/.venv/bin/python" -B -m flow.cli --json server start --instance "$INSTANCE" --engine "$ENGINE" --bind 127.0.0.1 --port "$PORT" --mode timed --seconds 30
```

Both workflows run `python scripts/build_iperf.py` before PyInstaller. The Windows workflow packages the x64 engine and its Cygwin runtime in the EXE and prepares the matching source and notices for distribution.

## File formats and implementation

- `network/flow_discovery.py` uses zeroconf to browse on demand. It reads IPv4, port and test settings from the service records. Results are unverified suggestions. The client checks the adapter and test plan again before connecting.
- `network/flow_client.py` checks the installed library and accepts only a bounded in-memory profile. It validates both receiver summaries against the interval bytes, durations, timing windows and configured limits before handing a result to the session.

- `pint.py`, `gui/flow_tab.py`, `gui/interface_picker.py` and `gui/port_tab.py` handle navigation, adapter selection, Port ID provenance, status and closure. `network/flow_engine.py`, `flow_path.py` and `flow_jobs.py` own processes, path evidence and execution.
- `network/flow_records.py` and `flow_exchange.py` parse stock JSON and newline-delimited JSON. Each **Original** export is the retained output of one direction. Failed or interrupted output may be incomplete. Stock imports remain unverified. No import can populate runnable settings.
- **Desktop JSON** is a UTF-8 object with `schema` equal to `pint.desktop.flow/1`, `units` equal to `{"rate":"Mbps","time":"s","transfer":"bytes","jitter":"ms","loss":"%"}` and a `runs` array. Each run has a unique UUID, origin, target, port, adapter, protocol, engine, start/end UTC, monotonic elapsed seconds, state, warnings and one or two directional legs. Each leg carries its role, local and remote endpoints, timing, receiver bytes and Mbps, optional sender estimate, transport metrics and path context. Missing numbers are null. The exact keys are frozen in `RUN_FIELDS` and `LEG_FIELDS`. The UI saves one selected record. Summary JSON excludes executable settings, raw logs and intervals. Files are limited to 16 MiB.
- `network/flow_native.py` validates against the [pinned public schema](../../network/flow_contract/run-v1.schema.json) and checks units, arithmetic and UTC windows. The [examples](../../network/flow_contract/examples) and [MIT licence](../../network/flow_contract/LICENSE) come from the companion's public v1 handover. The new Python dependency is `jsonschema`. The two specs package the schema. Native JSON exports a local client run or preserves an imported native document including unknown inert fields. Desktop uses a session-scoped endpoint UUID, a repeatable revision for the same configuration and standalone group/experiment IDs derived from the run. Local UTC bounds use the run anchor and monotonic offsets. Clock alignment and uncertainty remain unknown. Desktop does not establish persistent physical endpoint identity.
- `network/flow_group.py` displays `network.group/1` read-only. Participants, overlap, tolerance, reported rates and reasons come from the producer. A withheld aggregate stays unavailable. The handover supplied no separate group schema or group fixture. Tests use a labelled simulated report built from the public examples.
- `session.py`, `gui/export_tab.py` and `exporter.py` store one Quick Test per run and add **PiNT Flow** to XLSX only when populated. Rows share a run ID. Missing measurements are blank. The standalone ARP workbook and Port Scans CSV keep their existing formats. Regression coverage is in `tests/test_flow_*.py`.

## Single acceptance checklist

| State | Evidence or outstanding check |
| --- | --- |
| AV video path | Offline checks only. Real Desktop pairing, iPerf3 sender and receiver feedback, cancellation latency and physical AV paths still need verification. Earlier live speed tests below used other modes. |
| Passed locally | Desktop 1.8.0 on macOS 27.3 arm64. Verified the ZIP, strict ad hoc signatures, arm64 architecture, version, schema, engine dependencies and notices. The PowerShell parser test requires Windows. |
| Passed on Wi-Fi | The extracted Apple Silicon app selected bundled iPerf3 3.22.2 automatically. Quick Test against a separate Flow PC completed both five-second TCP directions with Ethernet still the default route on the same subnet. Both processes bound the Wi-Fi device and address. Per-adapter counters corroborated the path. Desktop reported a verified path and unchanged link for each direction. |
| Passed locally | The source UI at 1000 × 640 passed keyboard focus and Space activation, double Start, navigation, active banner, cancelled and unchanged picker, Clear Session and window close checks. Rebinding confirmed listener removal. No test target on opening. Earlier beta checks also covered a missing engine, explicit engine selection and 125% scaling. |
| Passed on real loopback | Stock iPerf3 3.22.2 in both roles. Sequential TCP, reverse, one-off partial, cancellation, 1 Mbps UDP, final-only output, IPv6 loopback, occupied port and busy/idle expiry. Counter wrap during high-rate TCP correctly withheld deltas without cancelling. Standalone Flow 0.2 accepted both Desktop directions using its standard listener. No managed session was used. |
| Passed offline | Real published **simulated** A/B fixtures yielded 80 and 90 Mbps receiver. Sender-only yielded 70 Mbps with unknown clock uncertainty. Standalone Flow 0.3 imported completed TCP, partial TCP and UDP exports from the bundled engine's loopback tests. Unknown versions, duplicate IDs, malformed files and withheld simulated group totals checked. |
| Passed offline | 125,000,000 bytes in ten seconds gives 100 Mbps. Four-stream 20 Mbps UDP gives 5 Mbps each. Fragmentation, omissions, missing data, truncation, route mismatch, missing source, scope syntax, adapter replacement, stale port, counter reset, simulated five-minute sleep, owned tree cleanup and unrelated process survival covered. |
| Passed offline | Empty, Flow-only and mixed workbooks reopened. Checked numeric and empty cells, switch association, formula safety, CSV, copy, redaction, duplicate/late events, ARP and Port Scans compatibility. |
| Passed on build machines | Both Mac architectures passed the packaged engine checks. The Intel app also opened under Rosetta and reviewed the selected Wi-Fi source. The Windows x64 EXE reached the packet capture setup prompt without Npcap. Its extracted engine and DLL matched the tested binaries. The engine ran without the build tools on the search path. |
| Pending platforms | Check the full Windows desktop workflow with and without Npcap, native Windows DPI, native Intel Mac UI and hardware sleep/resume. Run import, test and export on each target. Verify real scoped IPv6 and an original producer group export. |
| Pending wired baseline | Connect to an authorised managed switch. Identify the port, save IP details and run Quick Test. Compare observed endpoints and the actual switch port with the exported row. Check Monitor counters were not reset. |
| Pending PiNT Hardware | Enable PiNT Hardware v0.8 locally, read its wired IP, port and time remaining, keep management separate and run from Wi-Fi. Check that no earlier wired port is attached. Stop locally. |
| Pending two laptops | Run successive tests, stop the listener, swap client and server and repeat. Verify firewall behaviour without modifying it, expiry while busy and no listener after restart. |
| Pending link change | Unplug or change the selected adapter mid-test. Check cancellation, retained earlier evidence, cleared port context and no automatic restart. Repeat during serving and confirm the port closes. |

The physical test covered one Mac Wi-Fi client and one Flow PC. It establishes the selected path for that run. Throughput varies with the network and devices.
