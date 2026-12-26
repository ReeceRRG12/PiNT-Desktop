# PiNT Desktop 2.0.6

Local changes under review. The current public release is 2.0.5.

## Devices and exports

- Port ID ignores LLDP and CDP announcements with zero lifetime and waits for a current reply.
- The adapter picker brings the selected row into view when it opens.
- An ARP search warns if the adapter loses the address it used to send requests. Replies already received remain available.
- An mDNS printer appears under its main service even when the subtype arrives first. **Copy** follows the visible results. The CSV still contains all recorded services.
- Excel exports remove characters that cannot be saved in an XML worksheet. Accents and non-Latin names are preserved.
- The README explains what discovery can see and which results the session workbook contains.

## PiNT Tap

- Match measured rates to announced IPv4 source filters. Keep individual included senders in saved comparisons.
- Keep timing evidence when packets arrive just inside the edge of a dropout window.
- Compare keeps the last completed scan and measurement after a stopped retry on the same link. **New port** clears them.
- Reject saved priority intervals that extend beyond their recording.

## PiNT Flow

- Refresh the source selection after changing adapter from the AV page.
- Show small positive UDP loss separately from zero. Give the lost packet count when available.
- Explain which copy and CSV options remove identifiers. Ordinary Flow CSV and the session workbook can identify devices.
- Decline a new native test when the session has filled its 32 MiB document allowance. A nearly full session can still run out of room.
