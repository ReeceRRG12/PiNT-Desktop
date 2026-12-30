# PiNT Desktop 2.0.9

## PiNT Listener

Open **Diagnose → PiNT Listener**, choose one adapter and press **Start
listening**. You can see who is asking for an IPv4 address and which MACs
claim it without sending an ARP sweep.

- Inspect timestamped requests, replies, probes and announcements, with
  sender and target addresses and visible VLAN tags.
- Compare packet counts and average rates since Start by operation and
  sender. Check local capture drops and limits on retained history.
- Review possible duplicate addresses with both MACs and times. Two MACs
  claiming the same address within 60 seconds can also reflect proxy ARP,
  failover or reassignment. VLAN tags may be missing.
- A sidebar light shows when Listener is active on another page. Desktop
  makes room for it on shorter screens. Changing adapter stops capture
  and clears the observations. Link loss ends the run without a restart.
- Stop to inspect or clear the results, or preview a redacted CSV before
  saving. Listener keeps no raw captures and adds nothing to session exports.

The shared macOS capture reader now stops at an incomplete record instead
of passing a partial frame to a decoder.

See [PiNT Listener](listener.md) for the evidence limits and privacy controls.

## Review corrections

- Listener checks adapter identity before and after opening capture.
  Estimated times are marked and excluded from duplicate claims. Packet
  rows retain priority tags, and duplicate checks ignore VLAN ID zero.
  Only plausible targets receive the probe and announcement labels.
- Sorting follows live updates. CSV saves protect an existing file on
  failure. Shutdown retries delayed cleanup. macOS releases compiled filters
  even if installation fails. Short windows keep sidebar targets separate.
- Port ID rejects incomplete CDP and LLDP, handles tagged announcements
  and requests non-promiscuous capture. The picker leaves stopped capture
  services alone. Changing adapter or clearing a session resets old actions
  and invalidates pending scans across six tools.
- Port ID CSV and workbook exports rename **Management IP** to **Advertised IP**
  and append **Adapter** and **Observed UTC**. Update any imports that rely
  on the previous heading or exact column count. Session history
  identifies the original adapter for mDNS too. Flow rejects incomplete
  or mismatched port evidence on JSON import and save.
- ARP Scanner and SNMP Query gain Cancel. Sweep up to 65,536 addresses
  with a reply timeout of up to 60 seconds and a three-minute work budget.
  SNMP walks stop at 1,024 rows or 60 seconds. Limits report partial
  results when available. Cancellation discards pending results. An OS
  lookup or receive already in progress may need to finish first.
- A dedicated offline test runner sets up isolation before importing tests.

## Verification and limits

Listener and discovery checks used synthetic frames, offline capture files
and simulated adapters. Live packet capture in the packaged apps, physical
switches and real adapter changes have not been tested. Non-promiscuous
capture can miss announcements filtered by the driver. Desktop does not
validate the checksum inside an FDP announcement.

Opening PiNT Terminal from PiNT Desktop has not been tried on a Windows PC.
Traffic graphs and suspected storm diagnostics remain planned for 2.1.0.
