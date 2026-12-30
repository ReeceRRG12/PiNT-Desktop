# PiNT Listener

**Desktop 2.0.9 adds passive ARP listening.** Broader traffic graphs and suspected storm diagnostics
remain a proposal for 2.1.0.

## Passive ARP in 2.0.9

Open **Diagnose → PiNT Listener**. Use **Change** to select one connected
adapter that exposes Ethernet frames. Auto-detect disables Start. The
adapter does not need an IPv4 address. The usual Desktop capture permissions
and, on Windows, Npcap are required.

Choose **Start listening**. The status shows the adapter, local start time
and elapsed minutes and seconds. The sidebar light stays on if you visit
another page. **Stop** closes capture and keeps the observations available
for review. If the link disappears, check the adapter and press Start again.
Listener never switches to a different adapter or restarts on its own.
**Clear**, changing adapter, starting a new run and closing Desktop discard
the previous run. Listener checks identity before and immediately after
opening the adapter, then about once a second. A changed identity discards
the run. A known link going down stops it. If macOS masks the hardware
address, Listener checks the native interface index. Hardware that reuses
every visible identifier may be indistinguishable. No Listener results go
into the session workbook.

### What the three views show

- **Packets** shows the latest 256 ARP requests and replies, newest first,
  with local timestamps, sender and target IPv4 and MAC addresses and up to
  two observed VLAN tags. A zero target MAC appears as *Unknown*. A broadcast
  request from 0.0.0.0 for a plausible unicast address is a *Probe*. A
  broadcast request with matching unicast addresses is an *Announcement*.
  Each still counts as one request. See [RFC 826](https://www.rfc-editor.org/rfc/rfc826.html)
  and [RFC 5227](https://www.rfc-editor.org/rfc/rfc5227.html#section-1.1).
- **Senders** counts requests and replies by sender MAC. It tracks the first
  256 senders individually and groups the rest under *Other senders*.
  All rates are counts divided by the elapsed seconds since Start, including
  quiet periods. The totals include packets that have scrolled out of history.
- **Possible duplicates** shows two different MACs claiming the same IPv4
  address within 60 seconds on this adapter and observed VLAN stack. It shows
  both times and MACs. Only sender claims count. Probes and target addresses
  never establish ownership. There is room for 512 recent claims and the
  latest warning for each of up to 64 addresses and VLAN stacks. Warnings
  record earlier events in this run, so the conflict may have passed.

Click a column to keep that sort as new rows arrive. A **~** beside a time
marks a receipt estimate. Missing or implausible timestamps and clock shifts
can cause this. Those packets still count towards rates but cannot establish
a competing claim. Estimated times, detected drops and counter resets break
the comparison window. Earlier warnings remain visible. Priority tags with
VLAN ID zero stay on packet rows but contribute no VLAN to the comparison.
Other VLAN IDs keep their order and separate claims.

Proxy ARP, failover and address changes can explain a warning. *Unseen*
means the capture provided no VLAN tag. An adapter or driver can strip tags,
so separate networks may look alike. Only ARP reaching this adapter is
visible. Missing replies prove nothing about whether a device is present.
This evidence cannot identify a physical switch port.

**Capture drops** is the local capture counter sampled about once a second.
Until a second sample arrives, or if the counter resets or is unavailable,
the page shows *unknown*. It cannot measure network loss.
Ignored frames, older packet rows replaced and evicted claims or warnings
are reported separately from capture drops.

### Privacy and export

Saving writes a temporary file in the chosen folder and replaces the
destination only after the complete preview has been written and closed.

Listener sends no frames and performs no name lookups. It requests
non-promiscuous capture, checks the Ethernet link type and makes no
driver, privilege or adapter mode changes. It decodes at most 50 bytes of
each frame and retains only bounded metadata in memory. The page reads
snapshots twice per second without a per-packet queue.

After Stop, choose **Preview redacted CSV** to inspect the exact text
before saving. The export uses relative times and consistent aliases for
the adapter, IPs, MACs and VLANs within that file. It includes totals,
retained packet rows, sender counts and possible duplicates. Counts and
timings may still be sensitive. Cancel to leave the file unsaved.

## Proposed for 2.1.0, traffic graphs and suspected storm diagnostics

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

## Capture and lifecycle

The [Listener worker](../network/arp_listener.py) uses the exact interface
from the picker, a receive-only socket in [adapters](../network/adapters.py)
and the [Tap worker](../network/tap_listener.py) lifecycle, capture timestamps
and [drop counters](../network/tap_incidents.py). It never calls Tap's
active queries, multicast joins or [ARP Scanner](../network/arp_scanner.py).
The [decoder and observation store](../network/arp_events.py) handle
untagged Ethernet and up to two 802.1Q or 802.1ad tags. The
[page](../gui/listener_tab.py) ignores callbacks from previous runs.

Any future broader capture must keep explicit consent, bounded work per
cycle, minimal in-memory metadata and redacted exports. Never inject
traffic, make active changes or enable promiscuous mode. Monitor counters
alone cannot classify individual packets.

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
