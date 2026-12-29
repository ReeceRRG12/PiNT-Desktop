# PiNT Desktop 2.0.8

## Foundry Discovery Protocol in Port ID

Select the Ethernet adapter and choose **Identify port**. Desktop listens for
LLDP, CDP and FDP together. The first usable announcement supplies the result.
You get one observation per scan, even when a switch speaks several protocols.
Identifying the port again adds a separate observation to the session.

- An FDP result shows the advertised device, port and protocol, plus native
  VLAN and IPv4 where available. The Model card shows the hardware model
  or falls back to software. Exports include both when available.
- Desktop checks framing, protocol identifiers and field lengths to keep
  FDP separate from CDP.
- Check the **Advertised IP** before using Quick Launch. It can belong to a
  routed port. Desktop leaves the address blank if the FDP address list is
  ambiguous or unreadable. It never borrows an address from another packet.
- When the FDP hold time ends, the card, copy action and launch buttons expire.
  The historical session row remains available for CSV and Excel export.
  The existing **Management IP** export column contains the advertised address.
- Fresh FDP observations can accompany a verified adapter in Desktop Flow
  records. Desktop 2.0.7 cannot import records containing FDP port evidence.

A switch may forward an FDP announcement. Confirm the physical connection
before changing a port or trusting an address. See [Port ID evidence and
offline checks](port-id.md) for supported formats and remaining limitations.

## Verification and limits

Checked with synthetic Ethernet frames and offline PCAP replay. Physical
switches and live packet capture in the packaged apps have not been tested.
Desktop does not validate the checksum inside an FDP announcement. Download
checksums verify the release files separately.

Opening PiNT Terminal from PiNT Desktop has not been tried on a Windows PC.
