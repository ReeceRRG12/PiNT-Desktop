# PiNT Desktop 2.0.1

This patch fixes cases where PiNT Tap could report a clean stream despite packet loss or an interruption. It also keeps speed tests separate from stream checks and fixes dragging in long tables.

## PiNT Tap

- **Multicast groups.** A check now listens for traffic to the whole group before joining. If another UDP port on that group is already active, PiNT sends neither a join nor a leave. This avoids interrupting an existing receiver on a switch with fast leave.
- **Starting and stopping.** Stop cancels a pending join retry. PiNT times the first packet from a successful join request and sends a leave only if the adapter accepted a join. If both requests fail, PiNT reports the adapter problem.
- **VLAN selection.** Selecting a stream fills in its VLAN as well as its address and port. If several VLANs match a manual entry, PiNT asks which one to check. A tagged check only listens. Use an access port if the adapter hides tags.
- **Interruptions.** PiNT checks for silence at both ends of the measurement. With the port left blank, it follows the busiest port in the initial sample. Traffic on another port cannot keep a stopped stream looking healthy or change how PiNT reads its packet numbers.
- **Packet loss.** Repeated RTP packets and PTP Sync messages can no longer hide missing ones. Late arrivals fill only their own gaps, including when sequence numbers wrap. The clock history corrects the original bar.

Use a test port carrying no live production traffic. A high-rate stream can fill a link. The [Tap field guide](https://github.com/ReeceRRG12/PiNT-Desktop/blob/v2.0.1/docs/tap/README.md) explains the results and what PiNT sends.

## Flow and scrollbars

- Wait for **Check stream** or **List arriving streams** to finish before starting a PiNT Flow speed test or an iPerf3 client or server. The same protection applies if Flow starts first. Tap can still listen for clocks and devices.
- Drag anywhere on the visible scrollbar handle in a long table or text box. Clicking the middle of a short handle used to jump a page. Both horizontal and vertical bars now follow the pointer to either end.

## Updating

From 1.8.0 Beta 1 or later, choose **About PiNT → Check for updates**. On 1.7.1 or earlier, download manually once. Export any results you need and quit PiNT before replacing the EXE or Mac app. Saved preferences are kept.

On Mac, open the DMG for Apple Silicon or Intel and drag PiNT to Applications. The in-app updater uses the ZIP. The Windows build is unsigned. Mac builds use ad hoc signatures without Apple notarisation.

## Testing

This patch adds 26 tests, bringing the suite to 594. The offline checks cover multicast membership, failed sends, cancellation, VLAN selection, competing streams, packet numbering, clock history, overlapping checks and dragging scrollbars.

On an Apple Silicon Mac, 580 tests passed. Eleven live iPerf3 tests and three Windows checks were skipped. All 111 isolated Flow checks passed. The Mac interface was exercised at three window sizes with simulated data on Tk 8.6 and Tk 9.

The 2.0.1 changes have not been tested on a live AV network or with physical Dante equipment or a managed switch.
