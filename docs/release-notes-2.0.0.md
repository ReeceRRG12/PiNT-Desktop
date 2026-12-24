# PiNT Desktop 2.0.0

This release redesigns every page of PiNT, replaces the old animations, and adds stream and clock message checks to PiNT Tap for AV networks.

## New design

- **Every page** has been laid out again, with new icons, clearer results and calmer colours. Labels sit above their fields, and empty tables say what will appear in them.
- **Sidebar:** pages are grouped as Discover, Diagnose, Speed & AV and Session. PiNT Flow and PiNT Tap have moved from Diagnose to their own group.
- **Port ID** draws the cable between your computer and the switch. Pulses travel along it while PiNT listens, and it lights up once the switch is identified.
- **Progress:** the line under each page's controls replaces the old progress bars. It moves while a scan runs, and fills up during a port scan or speed test.
- **Animations** are short and follow your computer's own setting. You can also turn them off under **Settings**. They always stop during a PiNT Flow speed test, so that they cannot affect the result.
- **Monitor** now shows a history of its readings and counts how often the link was lost.
- **Copying:** click a value on Port ID or IP & DHCP to copy just that.
- **Settings** are saved as you change them. There is no Apply button any more.

## PiNT Tap

- **Check stream** measures one multicast stream for 10 seconds. It reports lost packets, the longest gap, the rate, the priority mark and the sender, then says in plain words what to look at.
- **Announced streams** lists what devices announce through SAP, as many AES67 devices do, and shows whether each stream follows the clock leader.
- **List arriving streams** counts what already reaches this port without asking for anything. That shows whether IGMP snooping is keeping other streams away.
- **Clock delivery** counts clock messages that were sent but never arrived, shows them over time and checks their priority mark.
- **Copy for IT** includes all of these.

PiNT now also joins the three groups where streams are announced. A stream check joins that stream only if it is not already arriving, and leaves it afterwards. A raw video stream can fill the link while it is checked, so use a port that carries nothing live.

The [field guide](https://github.com/ReeceRRG12/PiNT-Desktop/blob/v2.0.0/docs/tap/README.md) explains each result, what PiNT sends and the limits.

## Other changes

- **Hidden hardware addresses on macOS 27:** macOS can now show an app a stand-in for the adapter's hardware address. ARP Scanner, IP & DHCP and PiNT Tap build their own packets, and sending those with the stand-in could confuse other devices. PiNT now uses the address built into a wired adapter instead, or stops and says why. The 1.9.1 app and a test build of 2.0.0 were both shown the real address on macOS 27.3, so this is a precaution.
- **Keyboard:** the Tab key could move to controls on pages that were not open. It now stays on the open page and the sidebar.
- **Resizing** the window is smoother, because PiNT now redraws only the open page.
- **Adapter picker:** on Mac, it now opens in the middle of the window at launch, not at its top-left corner.
- **Lease times** on IP & DHCP now read like a date, such as 24 December 2026, 08:12. The exported workbook keeps the exact time that the computer gave.
- **Export** lists PiNT Flow records in this computer's own time, like the other results. They used to show UTC, which is an hour behind in a British summer.
- **Windows details:** the adapter picker, update window and Flow review now carry PiNT's own icon, and a stray gap on the About page has gone.

## Updating

From 1.8.0 Beta 1 or later, choose **About PiNT → Check for updates**. On 1.7.1 or earlier, download manually once. Export any results you need and quit PiNT before replacing the EXE or Mac app. Saved preferences are kept.

On Mac, open the DMG for Apple Silicon or Intel and drag PiNT to Applications. The in-app updater downloads the ZIP, which contains the same app.

The Windows build is unsigned. The Mac builds use ad hoc signatures and have no Apple notarisation, so the first launch may show a security warning.

## Testing

This release adds 93 offline tests, 568 in all.

On an Apple Silicon Mac, every page was opened and used with made-up results, with the Python and Tk versions used in the downloads and with the latest ones.

On Windows 11, in a virtual machine, the tests passed and every page and dialog was opened and used. Each network tool except PiNT Flow then ran on a virtual network, which has no managed switch for Port ID to find. PiNT Tap listened there to a test clock, a test querier and two test streams. It called the good stream clean, and counted the packets that had been held back from the other.

This release has not been tried on an Intel Mac, on a live AV network, or with Dante equipment or a managed switch. PiNT Flow has not been run on a live network since these changes.
