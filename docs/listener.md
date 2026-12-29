# PiNT Listener

**Proposal for review after Desktop 2.0.8. No implementation or release
approved.** A standalone passive diagnostics view in Desktop, with its own
Start and Stop controls.

## Stage 1, passive ARP in 2.0.9

Answer “Who is asking for this IPv4 address and who is claiming it?”

- Require a specific Ethernet interface. Show its name, capture state, start
  time and duration. Start only on request. Stop, close, adapter loss or a
  change of selection must end capture, close the handle and discard queued
  updates from the old run. Never fall back to the default route or restart
  automatically. An interface without an IP can still hear ARP.
- Show readable timestamps, request or reply, sender and target IPv4 and MAC,
  and observed VLAN tags. Mark an unspecified target MAC as unknown. Keep
  the original operation when labelling special cases. An IPv4 probe uses a
  zero sender IP, while an announcement is a broadcast request with matching
  sender and target IPs. [RFC 826](https://www.rfc-editor.org/rfc/rfc826.html)
  · [RFC 5227](https://www.rfc-editor.org/rfc/rfc5227.html#section-1.1)
- Show counts and packets per second by operation and sender. Count a labelled
  packet once. Flag **Possible duplicate address** when different sender MACs
  recently claimed the same non-zero IPv4 on the same interface and observed
  VLAN. Show both MACs and times. Ignore probes and never infer ownership
  from targets. Proxy ARP, failover and address changes can explain a match.
  Indicate uncertainty where tags are stripped or unavailable.

## Stage 2, traffic graphs and suspected storm diagnostics in 2.1.0

Answer “What traffic can this adapter see, and has its pattern changed?”

1. Make broader observation an explicit choice before starting. Separate
   Ethernet broadcast, other multicast and remaining visible traffic. Count
   each frame once. Graph packets/s and bits/s by class. Show top observed
   source MACs and protocols, and a bounded remainder bucket.
2. Divide counts and eight times original frame bytes by actual elapsed
   seconds on a monotonic clock. Use packet share or byte share of the local
   observed total for the same window and label the denominator. Show no
   percentage for an empty window. Mark truncated lengths without original
   sizes as lower bounds. Never equate these values to wire utilisation.
3. Offer configurable absolute rates, traffic shares, minimum sample volume
   and sustained duration. Show deviation from a rolling baseline learned
   from complete quiet windows for this interface. Exclude warm-up, gaps,
   loss and active alerts from baseline updates. A short burst or one
   broadcast in an otherwise idle interval must not trigger an incident.
4. Label **Suspected storm** with the interface, traffic class, measured
   values, threshold, duration, source breakdown, baseline and data quality.
   Require sustained recovery below a lower threshold to clear. Record one
   incident per episode. High traffic alone cannot establish a loop or
   network-wide storm.
5. Display capture drops, application queue loss and unknown counters
   separately from observed traffic. A reset starts a fresh counter interval.
   Flag incomplete windows and gaps. Do not fill them with zero, extrapolate
   lost packets or silently declare recovery. Local loss cannot establish
   network packet loss or spare capacity.

## Reuse and limits

| Existing Desktop code | Proposed reuse and boundary |
| --- | --- |
| [Adapter handling](../network/adapters.py) | Reuse exact interface lookup, Ethernet checks, bounded frame reads, original lengths and `missed` counters. Reject blank selection before lookup. The current `open_ethernet` socket permits sending and leaves promiscuous mode implicit. Require an explicit receive-only, non-promiscuous path and refuse unsupported backends. |
| [Tap worker](../network/tap_listener.py), [passive checks](../network/tap_checks.py) and [Tap UI](../gui/tap_tab.py) | Reuse worker shutdown, capture timestamps, cancellation, passive collection and stale-run handling. The main Tap listener sends IGMP joins and mDNS questions. Keep that path, active stream checks and transmit prerequisites out of Listener. |
| [Tap incidents](../network/tap_incidents.py) and [Monitor](../gui/monitor_tab.py) | Reuse bounded history and counter reset handling. Adapter counters can supply context but cannot classify individual packets. |
| [ARP scanner](../network/arp_scanner.py) | Its active sweep and reverse lookups must stay separate. Never call them from Listener. |

No injected frames, joins, queries, active mitigation, privilege elevation,
driver changes or promiscuous mode. Any change to these restrictions needs
separate consent. Read only the headers required. Discard frame bytes after
decoding. Keep only necessary metadata in memory. Cap history, per-source
state, incidents, queue size, work per cycle and UI refresh rate. Account
for any discarded work. Clear on reset or close. No automatic session log,
raw capture files or exports. Offer only explicit redacted exports, with a
preview and consistent per-export aliases for addresses and interfaces.

## Acceptance before any live trial

Use synthetic Ethernet records, offline PCAPs, fake counters and a controlled
clock. Verify interface isolation, cancellation, shutdown under load, no
sends or lookups, tagged and malformed ARP, conflicting senders, separate
VLANs, probe exclusion, redaction and bounded memory. For stage 2 verify
known lengths and rates, variable intervals, bursts versus sustained spikes,
multiple sources, baseline warm-up, recovery, missing samples, truncation,
drop counters and resets. Simulate load in small bounded batches. No real
storm, production capture or traffic generation.

Later assess DHCP, mDNS, IPv6 NDP and SSDP as independent opt-in decoders.
Keep address and service evidence separate from [physical port evidence](port-id.md).
