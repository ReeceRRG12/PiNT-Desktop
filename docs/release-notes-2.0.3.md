# PiNT Desktop 2.0.3

When the audio drops out, mark the moment in PiNT Tap. See what changed at this port and compare it with soundcheck or another port on a Dante or AES67 network.

## PiNT Tap

- Review DSCP packet counts and timed changes separately for stream senders and PTP Sync sources, including a return to the original mark. A steady unmarked software clock is informational.
- **Mark dropout** brings together clock leaders, Sync gaps, IGMP queries, stream interruptions, sequence gaps, late arrivals, marking changes and local capture drops for ten seconds on either side. Coverage and missing evidence are explicit.
- **Watch 2 min** measures one stream already reaching the port. It sends no join or leave. **Check stream** retains its separate ten-second measurement and conditional join. Choose the action explicitly. Pressing Return in an address field no longer starts a check that might join. **List streams** is the shorter name for the existing five-second scan.
- The watch stops on ambiguous VLANs, link or address loss, excessive frame rates and Stop. A previous check must finish leaving before another check or Flow can start. The footer can stop listening and a measurement together. Stream results scroll independently in short windows.
- Compare labelled local Desktop snapshots of soundcheck, the show or a second port. See changes in active queriers, leaders, announcements, arriving streams, marks and comparable sequence gap rates. Match untagged access ports manually for each pair.
- Copy the latest incident and practical next check for IT. Export redacted text for sharing or save a local JSON observation with identifiers for comparison. Neither format contains raw packets.
- Handle equal or missing Sync timestamps, keep sources separate, flag unreliable local capture counters and withhold loss on sequence restarts. Omit orphan fragments from the port list and flag incomplete snapshots.
- Include the new Tap modules in Windows packaging. See the [Tap field guide](https://github.com/ReeceRRG12/PiNT-Desktop/blob/v2.0.3/docs/tap/README.md) for controls, limits and field checks.

## Reading the evidence

A change at this port cannot identify which switch rewrote a marking or how the packet was queued. Check for local capture drops before treating a gap as network loss. The listener sends its usual control traffic when you start it. A passive watch alone sends nothing. Marking a dropout starts no capture and never extends a join.

## Updating

From 1.8.0 Beta 1 onwards, choose **About PiNT → Check for updates**. On 1.7.1 or earlier, download manually once. Export any results you need and quit PiNT before replacing the app. Your preferences are kept.

On Windows, replace the EXE. On Mac, open the DMG for Apple Silicon or Intel and drag PiNT to Applications. The in-app updater uses a ZIP of the same Mac app. The Windows build is unsigned. The Mac builds are ad hoc signed and have not been notarised by Apple.

## Checks

All 220 Tap tests passed with offline fixtures, including temporary remarking, steady unmarked sources, mixed senders, clock changes, capture drops and missing evidence. The Mac interface was checked at small window sizes. Field checks with physical Dante and AES67 equipment, managed switches, a Windows PC and an Intel Mac remain outstanding.
