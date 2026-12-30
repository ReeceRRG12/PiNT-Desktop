# What Port ID observed

Port ID listens on one adapter. A decoded Ethernet announcement is evidence
of a device and port advertised on that link. The sender can be mistaken or
impersonated, and an intermediate switch can forward FDP. Confirm the cable
and switch independently before making a change. FastIron 10.0.10 documents
FDP as disabled by default. Silence alone says little about the switch.
[RUCKUS FDP overview](https://docs.ruckusnetworks.com/prod/ruckus-docs/fastiron-10010-managementguide/%24/FoundryDiscoveryProtocoloverviewGUID-4C951D0A-F050-4DC7-96AA-FDBEC3D20C094en-US)

ARP and IPv6 neighbour discovery associate addresses with link-layer
identifiers. mDNS and SSDP advertise services. Neither class of observation
identifies a physical switch port. Keep a topology inferred from multiple
observations separate from the original, timestamped evidence.

## Desktop 2.1.1

Port ID captures in promiscuous mode again, as it did before 2.0.9. Switches
announce themselves to multicast groups that a computer does not join, so a
card or driver can discard them in its normal mode. The capture filter still
admits only LLDP, CDP and FDP. PiNT Listener keeps to the normal mode.

CDP must contain a device and port within the declared length. LLDP must
begin with a chassis ID, port ID and positive lifetime, once each and in that
order. An end marker is optional. An optional field that is damaged, unusual
or cut short is left out, and the rest of the announcement is kept. A field
sent twice with different values is left unknown. FDP keeps the stricter
rules described below.

A switch can advertise several management addresses, such as a loopback and
a VLAN address. Port ID lists each one once, in the order the switch sent
them. Choose one on the IP card for SSH, Telnet, HTTP and HTTPS. **Copy** and
the session exports keep every address. Desktop cannot tell which of them
answers from your port.

## Desktop 2.0.9

The picker does not start a stopped capture service. Check Npcap separately
if Windows cannot list capture adapters. All three decoders handle up to two
VLAN tags. They do not authenticate senders or validate checksums.

Changing adapter or clearing the session resets cards and actions. Session
exports append the resolved adapter and observed UTC, separate from the
local time the result was saved. The advertised IP still needs checking.

## FDP in the 2.0.8 source

1. **Identify port** ends at the first usable LLDP, CDP or FDP result.
   A repeat or another protocol cannot replace it, add fields or create a
   second session row. A deliberate rescan starts fresh. There is no ongoing
   neighbour table, ranking or cross-scan deduplication.
2. FDP requires a matching destination, 802.3 length, LLC/SNAP header
   (`aa aa 03 00 e0 52 20 00`), version 1 or 2 and a positive hold time.
   The decoder accepts zero to two 802.1Q or 802.1ad tags. It recognises
   `01:e0:52:cc:cc:cc` as used by lldpd and the Wireshark fixture, plus
   `00:00:00:cc:cc:cc` listed by RUCKUS. CDP requires the Cisco destination
   and Cisco SNAP identifier even though the protocol ID is shared.
   [lldpd identifiers](https://github.com/lldpd/lldpd/blob/master/src/daemon/protocols/cdp.h)
   · [RUCKUS destinations and forwarding](https://docs.ruckusnetworks.com/prod/ruckus-docs/fastiron-10010-managementguide/%24/FoundryDiscoveryProtocoloverviewGUID-4C951D0A-F050-4DC7-96AA-FDBEC3D20C094en-US)
3. Each field must fit inside the declared frame. Ignore unknown, bounded
   fields and Ethernet padding. Require both a readable device ID and port
   ID. Conflicting IDs invalidate the observation. Keep platform and software
   separate. Only a valid native VLAN in tagging information (`0x0102`)
   supplies the VLAN. Outer tags and the membership bitmap do not.
   [Wireshark Foundry dissector](https://github.com/wireshark/wireshark/blob/master/epan/dissectors/packet-foundry.c)
4. Quick Launch addresses come only from counted Net entries with IPv4
   NLPID `0xcc`. Repeated copies of the same usable address count once. From
   2.1.1 you can choose between several usable addresses. Opaque or malformed
   lists and IPv6-only lists leave the field blank. The switch can
   advertise a Layer 3 port address or a Layer 2 switch management address.
   Confirm the destination. [RUCKUS address fields](https://docs.ruckusnetworks.com/prod/ruckus-docs/fastiron-09010-commandref/%24/showfdpentryGUID-37B47182-2CE8-43A9-A945-C125903185F94en-US)
   · [lldpd address encoding](https://github.com/lldpd/lldpd/blob/master/src/daemon/protocols/cdp.c)
5. Expiry includes time spent in capture and UI queues. A zero hold time
   cannot create a result. Capture stops after a hit, so subsequent withdrawals
   and refreshes are unseen. Desktop clears live actions at expiry and keeps
   the historical row. Flow also requires the same adapter, continuity and
   its existing 90-second limit. A saved record retains the original protocol.

### Offline verification

[The synthetic tests](../tests/test_fdp.py) cover tagged frames, identity,
addresses, malformed lengths, mixed protocols, expiry, Quick Launch and exports.
[Record tests](../tests/test_flow_records.py) cover protocol validation,
redaction and exchange.

The [Wireshark synthetic PCAP](https://github.com/wireshark/wireshark/blob/master/test/captures/foundry_coverage.pcap.gz)
and [its generator](https://github.com/wireshark/wireshark/blob/master/test/captures/generators/foundry/mkfoundry.py)
provide an independent check. The compressed fixture used here had SHA-256
`7eeca4b8c62612ce20e4b52c5465cf0f0ef167586f4712900c68b4d65ee426b0`.
Offline tcpdump admitted zero frames with the
2.0.7 filter and ten with the 2.0.8 filter. Replaying the ten separately
through Desktop gave one complete observation, `switch-1`, `ethernet 1/1/1`,
`ICX6450-48`, VLAN 1 and a 180-second hold. Its opaque address prefix and
multiple addresses yielded no launch target. Feed the replay with a fixture
clock or fresh receipt times so archived timestamps cannot masquerade as a
current observation.

Desktop does not validate the FDP checksum. These fixtures cannot establish
which formats or destinations a particular firmware or driver delivers.
Before claiming hardware coverage, compare a consented, sanitised lab capture
against the sending switch's device, port, IP and VLAN configuration. Check
receive behaviour on macOS and Windows, including mixed advertisements.

## Future coverage

Proposals only, in recommended order. The linked lldpd tests are references
for independent fixtures. No physical captures were verified for these items.

1. **LLDP-MED** offers the most direct benefit on voice and PoE links.
   Extend the existing LLDP organisational TLV decoder, keeping LLDP identity
   and lifetime. Record endpoint class and capabilities, and keep voice and
   voice signalling policies (tagging, VLAN, priority and DSCP) separate from
   the port VLAN. Distinguish the advertised power source, role and request
   or allocation from measured draw and remaining switch budget. Policy alone
   cannot prove that a phone is present. Test a switch and an endpoint, absent
   policy, conflicting policies, both power roles and truncated TLVs.
   [Extreme LLDP-MED](https://documentation.extremenetworks.com/VOSS/SW/84/VOSSUserGuide/GUID-4F8C5E96-F355-46FC-9580-DADBB2DB802B.shtml)
   · [Power via MDI](https://documentation.extremenetworks.com/Switch%20Engine%20v33.6.1%20User%20Guide/content/documents/Switch_Operating_Systems/Switch_Engine/User_Guide/power_via_mdi_tlv.shtml)
   · [MED tests](https://github.com/lldpd/lldpd/blob/master/tests/integration/test_med.py)
2. **Extreme Discovery Protocol (EDP)** is the first candidate for another
   standalone decoder where Extreme switches lack LLDP coverage. Test switch
   and VLAN announcements separately, then mixed with LLDP. Require a
   verifiable switch ID and slot/port. Preserve VLAN IPs separately from the
   switch address. A VLAN-only packet must never fill Quick Launch.
   [Extreme EDP](https://documentation.extremenetworks.com/switchengine_32.5/GUID-8791FAA9-2996-459A-8689-21B51ABBB611.shtml) · [EDP tests](https://github.com/lldpd/lldpd/blob/master/tests/check_edp.c)
3. **SONMP/TDP** is worthwhile for sites with compatible Nortel or Extreme
   equipment. Test hello variants, sender MAC, IPv4 topology address and
   segment identifiers first. Require a verified physical port mapping before
   using a segment number as a port. A single hello cannot reconstruct the
   topology tables of other switches.
   [Extreme SONMP/TDP](https://documentation.extremenetworks.com/FABRICENGINE/SW/86/FabricEngineUserGuide/GUID-9F6E20E1-0785-4159-928B-F3D47A6A8C01.shtml) · [SONMP tests](https://github.com/lldpd/lldpd/blob/master/tests/check_sonmp.c)

Keep each future decoder passive. Require representative positive, missing,
malformed, expiry and mixed-protocol fixtures before adding it. Switch-side
collection and topology reconciliation remain separate PiNT Live work.
