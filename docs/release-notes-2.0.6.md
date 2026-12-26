# PiNT Desktop 2.0.6

Desktop 2.0.6 fixes cases where a scan could show a retired switch port, an Excel workbook could fail to reopen or a stream could be credited with another sender’s traffic.

## Devices and exports

- Port ID ignores LLDP and CDP announcements with zero lifetime and waits for a current reply.
- The adapter picker brings the selected row into view when it opens.
- An ARP search warns if the adapter loses the address it used to send requests. Replies already received remain available.
- Printers appear under their main mDNS service even when a subtype arrives first. **Copy** follows the visible results. CSV still contains all recorded services.
- Excel exports remove characters that cannot be saved in an XML worksheet. Accents and non-Latin names are preserved.
- The README explains what discovery can see and which results the session workbook contains.

## PiNT Tap

- Tap uses IPv4 source filters in stream announcements when matching measured rates. Saved comparisons keep individual sender addresses from inclusion lists.
- Dropout reports retain packet evidence just inside the observation window.
- Compare keeps the last completed scan and measurement after a stopped retry on the same link. **New port** clears them.
- Tap rejects saved priority intervals that extend beyond their recording.

## PiNT Flow

- Changing adapter on the AV page refreshes the source selection when you return to the client.
- Summaries distinguish UDP loss below 0.01% from zero and give the lost packet count when available.
- **Copy redacted** and **Redacted Flow CSV** are now clearly identified in the export guidance. Ordinary Flow CSV and the session workbook can identify devices.
- Desktop blocks new native tests when the session has filled its 32 MiB document allowance. A nearly full session can still run out of room. Export and clear your results before testing again.

## Verification

The regression tests use simulated packets, adapter changes, saved files and in-memory Flow data. Checks on physical links, live AV equipment and scaled displays remain outstanding.
