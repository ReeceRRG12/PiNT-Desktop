# PiNT Desktop 1.9.0

This release adds **Diagnose → PiNT Tap**, which checks the multicast side of a Dante or AES67 network from one switch port. It also fixes pages that could go blank on Mac, a window that opened too small on Windows, and buttons that could disappear in a small window.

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

- **Blank pages on Mac:** going back to a PiNT Flow page could show nothing until the window was resized. The Port Scanner's custom port boxes and Flow's Export menu could also come up empty. PiNT now redraws them each time they appear. Windows was not affected.
- **Small window on Windows:** with display scaling above 100%, PiNT opened in a window that was too small. It could hide part of the sidebar and the Copy and Export buttons under some tables. PiNT now opens at the right size and stays clear of the taskbar.
- **Missing Copy and Export buttons:** in a short window, the buttons under the table could be pushed out of view on the mDNS, ARP Scanner, Port Scanner, SNMP Query and Export pages. On the first four, selecting a long result could do the same. The table now gives up space instead, and long text beside the buttons is cut short. This affected Mac and Windows.
- **Missing Port ID buttons:** in a small window, a long switch description could push Copy and the SSH, Telnet, HTTP and HTTPS buttons out of view. The switch details now scroll above the buttons when there is not enough room. This also affected both.
- **Running from source on Mac:** with Tk 9, the main window opens in about 3.5 seconds instead of about 8 once you choose an adapter. The downloadable Mac apps use Tk 8.6 and never had that delay.
- The sidebar entries sit slightly closer together to make room for the new page.

## Updating

From 1.8.0 Beta 1 or later, choose **About PiNT → Check for updates**. On 1.7.1 or earlier, download manually once. Export any results you need and quit PiNT before replacing the EXE or Mac app. Saved preferences are kept.

On Mac, open the DMG for Apple Silicon or Intel and drag PiNT to Applications. The in-app updater downloads the ZIP, which contains the same app.

PiNT Tap needs the same packet capture access as Port ID. On Windows that means Npcap. On Mac, see the capture setup in the README.

The Windows build is unsigned. The Mac builds use ad hoc signatures and have no Apple notarisation, so the first launch may show a security warning.

## Testing

PiNT Tap has been tested offline with made-up packets, including 85 new tests, and in two three-minute runs on a live network with no AV equipment. It found the router's IGMP querier and correctly reported no clock and no Dante devices. In the second run, the multicast filtering check correctly picked out another computer's join. That network does not filter multicast, so the check has not been tried with IGMP snooping on. PiNT Tap has not yet been tried with Dante equipment or a managed switch. On Windows its pages have been opened, but it has not listened there. The field guide lists the first checks to make. Use a test system rather than a live show.

The blank page fix was checked on an Apple Silicon Mac with the Python and Tk versions used in the downloads, for both Apple Silicon and Intel. Each page and menu was hidden and shown again, then compared with a full redraw. It has not been tried on a real Intel Mac.

The window size and button fixes were checked in Windows 11 on a virtual machine at 125% scaling, with common laptop screen sizes simulated. They have not been tried on a real PC. The button fixes were also checked on a Mac, with the Python and Tk versions used in the downloads. On both, they were tried at five window sizes, with empty pages and with made-up results.
