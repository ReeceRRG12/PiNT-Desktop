# PiNT Desktop 1.9.0

This release adds **Diagnose → PiNT Tap**, which checks the multicast side of a Dante or AES67 network from one switch port. It also opens faster on Mac.

## PiNT Tap

- **Overview** shows the IGMP querier, the PTP clock leader and the Dante devices heard at one switch port, with a plain result at the top.
- **Two leaders in one clock domain** are flagged as a likely multicast fault. One PTPv1 and one PTPv2 leader is normal with AES67, so PiNT does not flag it.
- **Clocks** lists each PTPv1 and PTPv2 leader with its priority, followers and recent changes.
- **Querier** shows the querier's address, IGMP version and interval. It warns if there is none, more than one, or one without an address. **Nudge querier** tries to prompt a reply.
- **Multicast filtering**, on the Querier page, shows whether other devices' IGMP joins reach this port. If they do, multicast is probably not being filtered on the way, so a missing querier may not matter there.
- **Copy for IT** gives a plain summary for a ticket.

PiNT joins the PTP groups so that clock traffic reaches it through a switch with IGMP snooping. It never sends a leave for them, because that could interrupt another device on the same port.

The [field guide](https://github.com/ReeceRRG12/PiNT-Desktop/blob/v1.9.0/docs/tap/README.md) explains each result, what PiNT sends and the limits.

## Other changes

- **Faster opening on Mac:** once you choose an adapter, the main window is ready in about 3 seconds instead of about 8. This was measured on an Apple Silicon Mac. Windows is unchanged.
- The sidebar entries sit slightly closer together to make room for the new page.

## Updating

From 1.8.0 Beta 1 or later, choose **About PiNT → Check for updates**. On 1.7.1 or earlier, download manually once. Export any results you need and quit PiNT before replacing the EXE or Mac app. Saved preferences are kept.

On Mac, open the DMG for Apple Silicon or Intel and drag PiNT to Applications. The in-app updater downloads the ZIP, which contains the same app.

PiNT Tap needs the same packet capture access as Port ID. On Windows that means Npcap. On Mac, see the capture setup in the README.

The Windows build is unsigned. The Mac builds use ad hoc signatures and have no Apple notarisation, so the first launch may show a security warning.

## Testing

PiNT Tap has been tested offline with made-up packets, including 85 new tests, and in two three-minute runs on a live network with no AV equipment. It found the router's IGMP querier and correctly reported no clock and no Dante devices. In the second run, the multicast filtering check correctly picked out another computer's join. That network does not filter multicast, so the check has not been tried with IGMP snooping on. PiNT Tap has not yet been tried with Dante equipment, a managed switch or Windows. The field guide lists the first checks to make. Use a test system rather than a live show.

The faster opening was checked in a packaged Apple Silicon app. All four PiNT Flow pages looked identical to the previous version at two window sizes. Intel Macs have not been checked.
