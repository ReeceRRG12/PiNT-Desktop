## PiNT Desktop 1.8.0 Beta 1

This optional prerelease adds **Diagnose → PiNT Flow**. Desktop 1.7.1 remains the stable release. Download the beta manually to try it.

- Run a five-second TCP upload followed by a separate reverse download, or choose one direction. Advanced controls include rate-limited UDP.
- Review the intended adapter and source before sending traffic. Compare receiver measurements with link changes and recent switch port evidence where available.
- Leave a second laptop as a temporary server for up to five minutes. Any reachable iPerf3 client can use it. Expiry interrupts active tests.
- Copy a ticket summary, export a redacted Flow CSV or include the measurements in the session workbook. Import stock iPerf3 and supported native Flow records offline.

### Setup

Download the Windows x64 EXE or the Mac ZIP matching your processor. Extract the Mac app before opening it. Windows is unsigned. Mac packages are ad hoc signed and have not been notarised. Verify the download against SHA256SUMS.txt.

For live tests supply a trusted local iPerf3 executable through **Choose iPerf3**. It is not bundled. Flow requires neither Npcap nor a separate PiNT Flow installation. Use only authorised peers. Uncapped TCP can occupy available capacity.

[Five-minute walkthrough, screenshots and checks](https://github.com/ReeceRRG12/PiNT-Desktop/blob/v1.8.0-beta.1/docs/flow/README.md)

### Beta coverage

Live loopback checks used iPerf3 3.22.2 on Apple Silicon, including a standalone Flow standard listener. Physical switch, Wi-Fi, PiNT Hardware, Windows and Intel Mac field testing remains pending. Loopback rates do not establish physical link performance.
