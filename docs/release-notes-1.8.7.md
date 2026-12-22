# PiNT Desktop 1.8.7

This release fixes nine bugs that could hide or mislabel results. It also adds DMG downloads for Mac.

## Port ID

- **LLDP:** if a port has both an interface name and a description, the interface name is now the main value, such as `Gi1/0/12`, with the description beneath it. Previously the description replaced it. If a switch sends only a local index, the description stays first and the index appears beneath it.
- **CDP:** Model now shows the hardware instead of the software version. The native VLAN is shown.
- UDLD, VTP and DTP frames are no longer mistaken for CDP, which could end a scan early with the wrong details.

## IP Info & DHCP

- Options 44 (WINS), 66 (TFTP server), 67 (boot file) and other named options were missing and now appear. Option 150 (TFTP server address) is requested and labelled.
- Search domains (option 119) are readable. Binary values such as option 43 show as hex.

## Other fixes

- **SNMP:** some MAC addresses and binary values showed as garbled text. They now show as MAC addresses or hex.
- **Monitor:** counters that cannot be read show a dash instead of zero or a negative number. If an adapter returns or its counters restart, counting starts again with a notice. macOS does not report transmit drops, so that value always shows a dash there.
- **Port Scanner:** an unreachable network is reported as an error instead of zero open ports. A host that does not answer still shows no open ports, with a note that it may be offline.
- **mDNS:** devices already found are kept if a query fails, and the search is marked incomplete.
- **Clear Session:** mDNS and IP results from a scan already running are discarded instead of being added to the new session.

## Exports

The Port Scans sheet has a new last column, **Port Detail**. For CDP switches, **Model / Description** contains the hardware model and software version.

## Updating

From 1.8.0 Beta 1 or later, choose **About PiNT → Check for updates**. On 1.7.1 or earlier, download manually once. Export any results you need and quit PiNT before replacing the EXE or Mac app. Saved preferences are kept.

On Mac, open the DMG for Apple Silicon or Intel and drag PiNT to Applications. The in-app updater downloads the ZIP, which contains the same app.

The Windows build is unsigned. The Mac builds use ad hoc signatures and have no Apple notarisation, so the first launch may show a security warning.

## Testing

The fixes were tested offline with simulated packets and replies, including 25 new regression tests. They have not yet been checked against physical switches, DHCP servers or SNMP devices. LLDP port formats vary by vendor.
