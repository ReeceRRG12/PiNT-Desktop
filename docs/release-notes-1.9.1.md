# PiNT Desktop 1.9.1

This release fixes faults found in a full review of 1.9.0. Scans now stay on the adapter you chose, PiNT Tap checks each VLAN separately, and stopping an iPerf3 test in the Windows app keeps its result. There are no new pages.

## Adapters and scans

- **Current details:** PiNT reads your adapters, addresses and routes again before each scan, and each time the adapter picker opens. 1.9.0 read them once, at launch, so scans could use old details after you changed cable or network.
- **ARP Scanner** sends from the chosen adapter, with that adapter's own MAC and IP address. With Wi-Fi and Ethernet on the same network, 1.9.0 could use the wrong ones.
- **Large ARP sweeps** go out at a steady rate, so devices are no longer missed on big subnets. PiNT says if a sweep was cut short or the adapter lost its link partway. A /16 takes a little over a minute.
- **Port Scanner and SNMP Query** use the chosen adapter too. Choose **Auto-detect** to let your computer pick the route, for example to reach a host over a VPN. If a host does not answer on the chosen adapter, the message suggests this.
- **Monitor** follows the same adapter as the other tools on Auto-detect. A Mac port with no cable now shows Down. On Windows, duplex is now read from the adapter, and so are speeds above 4 Gbps. They show Unknown until Windows answers, usually within a few seconds.
- **The ARP export** is named after the subnet that was scanned, even if you have typed another since.
- On Windows, ARP Scanner no longer lists the PC it runs on.

## PiNT Tap

- **Each VLAN is checked separately.** A querier on another VLAN no longer hides a missing one.
- **A PTPv2 clock no longer counts as Dante's clock.** There are two new results for this: **No PTPv1 clock heard**, and **Dante clock not confirmed** when Dante devices answered on a VLAN or subnet where PiNT heard no PTPv1 clock.
- **A clock that was switched off** no longer holds the headline. PiNT lets it go after five minutes if another clock carries on.
- **Several leaders at Start** no longer count as changes, so PiNT does not go on saying that the leader keeps changing.
- **More than 16 devices leading at once** could hide the fault. PiNT now remembers 64.

The [field guide](https://github.com/ReeceRRG12/PiNT-Desktop/blob/v1.9.1/docs/tap/README.md) explains each result.

## PiNT Flow

- **Stopping an iPerf3 test in the Windows app** showed an internal error and lost the result. It now says that you stopped it, and keeps the parts that finished.
- **Port ID details** stay with an iPerf3 result even if you had the Speed test page open first.
- Results leave link speed and duplex empty when PiNT does not know them.

## Other fixes

- **SNMP table presets** now read the whole table. In 1.9.0 they showed a single result of "(noSuchObject)". A GET that finds no value now says so.
- **Long messages** no longer push buttons out of view on seven pages. When Windows cannot give its IP settings, IP Info shows a short reason instead of the whole command.
- **The mDNS CSV** opens in Excel on Windows with accents intact.
- **Windows:** PiNT is stricter about which programs and libraries it uses.
- The [third-party notices](https://github.com/ReeceRRG12/PiNT-Desktop/blob/v1.9.1/THIRD_PARTY.md) now cover PyInstaller's launcher, which the Windows build changes.

## Updating

From 1.8.0 Beta 1 or later, choose **About PiNT → Check for updates**. On 1.7.1 or earlier, download manually once. Export any results you need and quit PiNT before replacing the EXE or Mac app. Saved preferences are kept.

On Mac, open the DMG for Apple Silicon or Intel and drag PiNT to Applications. The in-app updater downloads the ZIP, which contains the same app.

The Windows build is unsigned. The Mac builds use ad hoc signatures and have no Apple notarisation, so the first launch may show a security warning.

## Testing

This release adds 75 offline tests, 475 in all.

On a Windows 11 virtual machine, trial copies with these changes were compared with 1.9.0. That covered stopping iPerf3, link details, long messages at 125% scaling, SNMP presets, and the programs and libraries PiNT uses. ARP sweeps, port scans, SNMP and mDNS searches and a short Port ID listen also ran on that machine's own network.

The PiNT Tap fixes were checked with made-up traffic only. This release has not been tried with Dante equipment, a managed switch, a port set to half duplex, a real Windows PC or a real Intel Mac.
