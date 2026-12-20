# PiNT Flow in Desktop

Field guide for Desktop **1.8.0**, updated 20 December 2026. Open **Diagnose → PiNT Flow**. Local checks used PiNT Flow 0.2 as the companion. The screenshots below were captured during development on the 1.7.1 base.

[Client](client.png) · [Path review](review.png) · [Live interval](running.png) · [Server](server.png) · [Results](results.png)

The screenshots show the actual macOS source build with a loopback adapter supplied by the test harness. The example runs used one second per direction. Their rates measure traffic inside the Mac.

## Five minutes in the field

1. **0:00, choose the path.** Select the wired adapter in Desktop. Use **Port ID** for a fresh LLDP or CDP observation and **IP & DHCP** for a snapshot. Check **Monitor** for link speed, duplex and drops if needed. Flow leaves Monitor and other tools alone. Let competing scans finish for a quieter baseline.
2. **1:00, prepare the peer.** On an authorised second laptop, open **PiNT Flow → Server** and select its wired LAN address and port. Choose **Timed** in standalone PiNT Flow 0.2 or **Successive tests** in PiNT Desktop. Press **Start server** and wait for **Ready**. Alternatively, enable an authorised PiNT Hardware listener locally and read its wired test address, port and remaining time. Keep the management hotspot separate. For Wi-Fi testing put the client on the Wi-Fi under test and leave the server wired.
3. **2:00, review.** On the client, choose **PiNT Flow → Client**. Choose a trusted local iPerf3 executable if prompted. Enter the peer's IP or hostname and separate port, usually 5201. Enter IPv6 without brackets, with a local scope such as `fe80::2%en0` where required. Choose the intended source and press **Start**. Pick the resolved destination and compare the adapter, bind and OS source. Cancel and change adapter or explicitly choose **Use OS route** if they differ. The review does not connect to the server.
4. **3:00, measure.** Press **Start test** only on the authorised path. Quick Test opens two sequential sessions, five seconds of uncapped TCP upload followed by five seconds of reverse download, one stream each. It can occupy available capacity. For a one-off listener choose one direction. **Advanced** supports 1 to 60 seconds, 1 to 8 streams, a reporting interval from 0.25 to 10 seconds within the duration and UDP at 0.01 to 1,000 Mbps total. UDP starts at 1 Mbps, divided across streams. Unsupported options are rejected before load. Use **Stop** at any time.
5. **4:00, save and stop.** Check each direction's actual duration, role, bytes, path and link warnings. Use **View details**, **Copy summary**, or **Session workbook → Export XLSX**. On the server press **Stop server** and confirm **Stopped**. Export before clearing or quitting. If only upload completed, re-enable the listener, choose **Retry missing** and review the new test. **Run again** restores local settings. Both actions require Start and create a separate run.

The PiNT Desktop server stops after five minutes even when busy. Sleep counts towards expiry. Changing adapter, losing the bound address, clearing the session or quitting also stops it. An active banner leads back from other tools. Stock listeners allow any reachable client without pairing. TCP control and data use the selected port. UDP tests also need UDP data on that port. The app leaves firewall policy alone. Use **Copy client example** for a stock command, replacing the interface scope on the client if indicated. Listener observations stay separate from client results.

## Reading the evidence

- **Verified** means the selected adapter was up, the predicted OS source agreed with the bind, and iPerf3 reported matching socket addresses with no observed path change. This checks local evidence only. A matching address cannot prove every hop or exclude a brief reconnection between samples.
- If the selected adapter has no usable address, change adapter or explicitly choose **Use OS route**. OS-routed results are unverified and omit the selected adapter’s counters and switch details. Tests against the adapter’s own Ethernet or Wi-Fi address cannot verify a physical link. Use a second device for field measurements.
- Switch data requires a fresh Port ID observation on an explicit adapter with a MAC, unique address and observed continuity. It expires after 90 seconds or a sampling gap over five seconds. Link, adapter and counter discontinuities invalidate it. A counter reset or wrap makes affected deltas unavailable. Interface counters include other traffic. OS link rate, wireless PHY rate and measured application throughput are different quantities. Rates alone do not identify a fault.
- The receiver rate is eight times application bytes divided by actual measured seconds and 1,000,000. Sender estimates are labelled. Directions remain separate. The live plot uses only reported intervals. Final-only engines show elapsed progress and pending values. TCP retransmissions, UDP loss and jitter and interface drops are separate.
- Results exist in memory. **Clear Session** stops active Flow work, discards its outstanding result and clears earlier session entries. It also invalidates Port ID association. The session holds at most 100 Flow records, 32 MiB of native documents and the latest 16 MiB of original leg output. Original output is limited to 4 MiB per leg. Export important originals promptly.
- **Copy redacted** and **Redacted Flow CSV** retain labelled outcomes, protocol, durations, numeric measurements and link flags. They remove identifying addresses, adapter and switch details, host and wireless names, persistent IDs, times, free text, paths and raw evidence. CSV uses temporary row-group numbers. The mixed session workbook, ordinary copy, standard CSV, JSON and originals can identify devices. Raw iPerf3 data can contain system information and a session cookie.

## Launch and reproduce

From the Desktop root with Python 3.11+ and Tk, use an activated virtual environment. Run the first command during provisioning if needed. An offline deployment can provision from an approved local wheel directory with `--no-index --find-links`. A packaged app needs no separate Python installation.

```sh
python -m pip install -r requirements.txt
python pint.py
python -m unittest discover -s tests -v
```

For live work install or supply a trusted local iPerf3 separately. Desktop checks standard locations including Homebrew, MacPorts and Windows Program Files under iperf3 or iperf. **Choose iPerf3** selects a file for this launch. Only version and help are queried during detection. There are no engine downloads, remote configuration, discovery probes, pairing, cloud accounts or extra services. Capture privileges and Npcap are unnecessary for Flow sockets. Port ID still requires working capture. Without an engine the Results view, imports and exports work offline.

The following were the local verification commands. The temporary directory is machine-specific. The venv used Python 3.14.4, CustomTkinter 6.0.0, psutil 7.2.2, openpyxl 3.1.5, jsonschema 4.17.3 and PyInstaller 6.22.3 from offline caches. The executable was an isolated copy of the locally compiled stock iPerf3 3.22.2 arm64 binary described by the companion checkout. No binary is included in Desktop.

```sh
T=/path/to/local/test-directory
PY="$T/venv/bin/python"
"$PY" -m unittest discover -s tests -v
PINT_TEST_IPERF3="$T/iperf3" "$PY" -m unittest discover -s tests -v
PINT_TEST_IPERF3="$T/iperf3" PINT_TEST_FLOW_EXPORTS="$T" "$PY" -m unittest discover -s tests -p test_flow_loopback.py -v
PYINSTALLER_CONFIG_DIR="$T/cache" "$PY" -m PyInstaller --distpath "$T/dist" --workpath "$T/build" --noconfirm pint-macos.spec
codesign --verify --deep --strict "$T/dist/PiNT.app"
```

Set `PINT_TEST_IPERF3` only to a trusted absolute executable path. The ten opt-in tests allocate private loopback ports and stop their own processes. The optional export directory must exist. The separate consumer check ran in the reference environment with bytecode writing disabled.

```sh
REF="/path/to/PiNT-Flow"
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$REF" "$REF/.venv/bin/python" -B -c 'from pathlib import Path; from flow.exchange import load; import sys; [load(p) for p in Path(sys.argv[1]).glob("*/native.json")]' "$T"
```

For the rendered check, a temporary Tk harness supplied lo0, empty preferences and an isolated instance of the documented standard listener. The equivalent listener command uses an unused loopback port, a unique instance and a short deadline. Wait for Ready, use that port in Desktop, then stop the temporary instance. No reference checkout is required in the field.

```sh
PYTHONPATH="$REF" XDG_RUNTIME_DIR="$T" "$REF/.venv/bin/python" -B -m flow.cli --json server start --instance "$INSTANCE" --engine "$T/iperf3" --bind 127.0.0.1 --port "$PORT" --mode timed --seconds 30
```

For a Windows x64 build the existing workflow uses `python -m PyInstaller --noconfirm pint.spec`. The Mac workflow runs `python -m PyInstaller --noconfirm pint-macos.spec` with the target Python architecture.

## File formats and implementation

- `pint.py`, `gui/flow_tab.py`, `gui/interface_picker.py` and `gui/port_tab.py` handle navigation, adapter selection, Port ID provenance, status and closure. The icon reuses the existing Monitor artwork with the existing text fallback. `network/flow_engine.py`, `flow_path.py` and `flow_jobs.py` own processes, path evidence and execution.
- `network/flow_records.py` and `flow_exchange.py` parse stock JSON and newline-delimited JSON. Each **Original** export is the retained output of one direction. Failed or interrupted output may be incomplete. Stock imports remain unverified. No import can populate runnable settings.
- **Desktop JSON** is a UTF-8 object with `schema` equal to `pint.desktop.flow/1`, `units` equal to `{"rate":"Mbps","time":"s","transfer":"bytes","jitter":"ms","loss":"%"}` and a `runs` array. Each run has a unique UUID, origin, target, port, adapter, protocol, engine, start/end UTC, monotonic elapsed seconds, state, warnings and one or two directional legs. Each leg carries its role, local and remote endpoints, timing, receiver bytes and Mbps, optional sender estimate, transport metrics and path context. Missing numbers are null. The exact keys are frozen in `RUN_FIELDS` and `LEG_FIELDS`. The UI saves one selected record. Summary JSON excludes executable settings, raw logs and intervals. Files are limited to 16 MiB.
- `network/flow_native.py` validates against the [pinned public schema](../../network/flow_contract/run-v1.schema.json) and checks units, arithmetic and UTC windows. The [examples](../../network/flow_contract/examples) and [MIT licence](../../network/flow_contract/LICENSE) come from the companion's public v1 handover. The new Python dependency is `jsonschema`. The two specs package the schema. Native JSON exports a local client run or preserves an imported native document including unknown inert fields. Desktop uses a session-scoped endpoint UUID, a repeatable revision for the same configuration and standalone group/experiment IDs derived from the run. Local UTC bounds use the run anchor and monotonic offsets. Clock alignment and uncertainty remain unknown. Desktop does not establish persistent physical endpoint identity.
- `network/flow_group.py` displays `network.group/1` read-only. Participants, overlap, tolerance, reported rates and reasons come from the producer. A withheld aggregate stays unavailable. The handover supplied no separate group schema or group fixture. Tests use a labelled simulated report built from the public examples.
- `session.py`, `gui/export_tab.py` and `exporter.py` store one Quick Test per run and add **PiNT Flow** to XLSX only when populated. Rows share a run ID. Missing measurements are blank. The standalone ARP workbook and Port Scans CSV keep their existing formats. Regression coverage is in `tests/test_flow_*.py`.

## Single acceptance checklist

| State | Evidence or outstanding check |
| --- | --- |
| Passed locally | Desktop 1.8.0 on macOS 27.3 arm64. Of 188 tests, 177 passed offline and 187 passed with loopback enabled. The Windows PowerShell parser test requires Windows. The extracted local ZIP passed strict ad hoc signature verification and a seven-second launch check with no listening TCP socket or running engine child. The harness then terminated its own test process. GUI interaction was exercised from source. |
| Passed locally | The source UI at 1000 × 640 passed keyboard focus and Space activation, double Start, navigation, active banner, cancelled and unchanged picker, Clear Session and window close checks. Rebinding confirmed listener removal. No test target on opening. Earlier beta checks also covered a missing engine, explicit engine selection and 125% scaling. |
| Passed on real loopback | Stock iPerf3 3.22.2 in both roles. Sequential TCP, reverse, one-off partial, cancellation, 1 Mbps UDP, final-only output, IPv6 loopback, occupied port and busy/idle expiry. Counter wrap during high-rate TCP correctly withheld deltas without cancelling. Standalone Flow 0.2 accepted both Desktop directions using its standard listener. No managed session was used. |
| Passed offline | Real published **simulated** A/B fixtures yielded 80 and 90 Mbps receiver. Sender-only yielded 70 Mbps with unknown clock uncertainty. Flow's own importer accepted completed TCP, partial TCP and UDP exports. Unknown versions, duplicate IDs, malformed files and withheld simulated group totals checked. |
| Passed offline | 125,000,000 bytes in ten seconds gives 100 Mbps. Four-stream 20 Mbps UDP gives 5 Mbps each. Fragmentation, omissions, missing data, truncation, route mismatch, missing source, scope syntax, adapter replacement, stale port, counter reset, simulated five-minute sleep, owned tree cleanup and unrelated process survival covered. |
| Passed offline | Empty, Flow-only and mixed workbooks reopened. Checked numeric and empty cells, switch association, formula safety, CSV, copy, redaction, duplicate/late events, ARP and Port Scans compatibility. |
| Pending platforms | Windows x64 with and without Npcap, Windows iPerf3 dependencies and process ownership, native Windows DPI, macOS Intel and hardware sleep/resume. Run the packaged workflow through import, test and export on each target. Verify real scoped IPv6 and an original producer group export. |
| Pending wired baseline | Connect to an authorised managed switch. Identify the port, save IP details and run Quick Test. Compare observed endpoints and the actual switch port with the exported row. Check Monitor counters were not reset. |
| Pending Wi-Fi and hardware | Enable PiNT Hardware v0.8 locally, read its wired IP, port and time remaining, keep management separate and run from Wi-Fi. Check that no earlier wired port is attached. Stop locally. |
| Pending two laptops | Run successive tests, stop the listener, swap client and server and repeat. Verify firewall behaviour without modifying it, expiry while busy and no listener after restart. |
| Pending link change | Unplug or change the selected adapter mid-test. Check cancellation, retained earlier evidence, cleared port context and no automatic restart. Repeat during serving and confirm the port closes. |

Loopback verifies software behaviour only. No physical link, radio, switch, PiNT Hardware or field throughput was validated.
