# PiNT Desktop 1.8.0

**Diagnose → PiNT Flow** measures throughput between two devices. Quick Test runs a five-second TCP upload followed by a five-second download. Use an authorised server that accepts successive tests. Uncapped TCP can occupy the available capacity.

- Review the destination, adapter and expected source address before starting. Use **Direction** for a single test or **Advanced** for rate-limited UDP.
- Run a temporary server on a second laptop for up to five minutes. Any reachable iPerf3 client can use it. Expiry stops active tests.
- Compare receiver measurements with link changes and recent switch port observations. Copy a redacted summary or export results with the session workbook.
- Open stock iPerf3 reports and supported PiNT Flow records offline. Flow sockets work without Npcap.

## Changes since Beta 1

Desktop includes iPerf3 3.22.2. Enter the Flow server IP and port to get started. **Advanced** lets you select a trusted alternative for this session or switch back to the bundled copy.

On macOS, select Wi-Fi even when Ethernet is connected. Desktop checks the route through the selected adapter and binds both test directions to it. Check **Device bind** and **OS source** in the review before starting.

For **UDP to a Windows server**, choose **1** under **Advanced → Streams**. Parallel UDP can time out with the bundled Windows server. Desktop warns before a parallel UDP test and keeps your chosen stream count. Quick Test uses TCP and is unaffected.

Desktop keeps the selected result when another tool adds session data. Choosing the OS route omits the selected adapter’s counters and switch details. A lost connection no longer selects the OS route automatically. Testing the adapter’s own address warns that a second device is needed to measure the network.

Desktop preserves the reported UDP loss percentage, distinguishes sender estimates from receiver measurements in older reports and keeps valid TCP results when the sender cannot report retransmissions.

## Updating

**1.7.1 or earlier** requires a one-off manual download. Versions 1.7.0 and 1.7.1 check the old repository address. **1.8.0 Beta 1** users can choose **About PiNT → Check for updates**.

Choose the Windows x64 EXE or the Mac ZIP for Apple Silicon or Intel. Check it against `SHA256SUMS.txt`. Export any results you need, quit PiNT and replace the previous EXE or extracted Mac app. Saved preferences are retained.

The Windows build is unsigned. The Mac builds use ad hoc signatures and have no Apple notarisation.

[Five-minute field guide and testing limits](https://github.com/ReeceRRG12/PiNT-Desktop/blob/v1.8.0/docs/flow/README.md)
