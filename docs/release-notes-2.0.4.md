# PiNT Desktop 2.0.4

Desktop adds [AV video path](flow/README.md#av-video-path) under **Speed & AV → PiNT Flow**. Desktop runs the client at either end. No separate local Flow app is required.

## AV video path

- Try nine offline examples or select a DM-NVX-363 setting or custom bitrate. Check one profile or step up to a load ceiling, then confirm a clean rate for 30 seconds.
- Review direction, adapter, peer, peak load and maximum duration. Live use requires a compatible Flow AV v1 peer, a single-use invitation and fresh confirmation of an isolated network or maintenance window. The test uses one paced iPerf3 UDP stream. An ordinary iPerf3 server cannot supervise it.
- Stop from either end. Excessive loss, missing feedback, path changes and time limits end the test. Stopped and inconclusive tests give no recommendation.
- Compare sender and receiver rates, loss, jitter, worst intervals, clean rates and compatible settings. Adjust the Desktop reserve and allow 5% extra for AV. A unicast result cannot certify a codec or multicast delivery.
- Import or save shared AV v1 JSON with its original 15% reserve. Copy a summary for IT, save text or include trial evidence and the selected Desktop budget in a separate workbook sheet. Existing speed reports keep their formats.

## PiNT Tap

Flow and Tap stream checks, watches and listings remain mutually exclusive in either start order. Listening can continue. [Tap](tap/README.md) labels observations overlapping a live synthetic test. Snapshots with those periods use `pint.desktop.tap/2` and need Desktop 2.0.4 or later. Older snapshots remain readable.

## Desktop controls

- Keep Stop and the first Tap table row in view on compact windows. Release the Desktop interface before Python shuts down to avoid late Tk cleanup on exit.

## Verification limits

Desktop AV checks are offline. The package checks replay the shared example and verify the saved result on Windows and both Mac architectures. Live pairing, real iPerf3 telemetry, stop timing and behaviour on physical Windows and Mac paths remain unverified. A simulation cannot qualify a site.
