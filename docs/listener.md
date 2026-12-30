# PiNT Listener

**Desktop 2.1.0 adds passive traffic diagnostics.** ARP listening
remains the default. Choose broader observation explicitly before starting
to see [traffic graphs and suspected storm diagnostics](#visible-traffic-in-210).

**Desktop 2.1.1** also flags a storm that is too fast to capture in full,
and keeps checking for duplicate addresses during long runs.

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
a competing claim. Listener realigns the computer's clocks about once a second,
so ordinary drift does not matter. Estimated times, a corrected clock, a sleep,
detected drops and counter resets break the comparison window. Earlier warnings
remain visible. Priority tags with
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

## Visible traffic in 2.1.0

To compare traffic classes, use **Change** to select an adapter, choose
**ARP + visible traffic** under **Next run**, review **Thresholds…** and
press **Start listening**. The menu and thresholds lock for this run.
The ARP views still work. **Show ARP** and **Show traffic** switch views
without restarting capture. A warning on the traffic button identifies an
unresolved incident while you inspect ARP. Changing adapter resets the mode
to **ARP only**. Limits stay in memory for this tab and apply on Start.

### Read the graphs

Each frame counts once. Broadcast has an all-ones Ethernet destination.
Multicast includes other group destinations. Other includes the remaining
visible traffic, including frames with too little destination information.
The driver may include local transmissions or strip tags. The view is
limited to frames delivered to the selected adapter. It cannot measure
network-wide load, wire utilisation, network packet loss or spare bandwidth.

The graphs stack **packets/s** and **bits/s** for the last 120 intervals.
Each interval normally lasts about a second. Its width represents actual
elapsed time. The table describes the latest sampled interval. For example,
60 broadcasts out of 240 frames in 1.5 seconds give 40 broadcast packets/s
and a 25% packet share. If those 60 frames account for 9,000 original bytes,
that is 48,000 observed broadcast bits/s.

- Counts and eight times the original frame bytes are divided by elapsed
  monotonic time. Rates reflect when the worker processes frames. Buffering
  can shift traffic between intervals. No wire overhead is added.
- **Packet share** uses all packets observed in that same interval.
  An empty interval has no share. **Δ packets/s** is the difference from
  the mean of up to 30 previous quiet, complete intervals on this run.
  It reads **Learning** until there are three. Pending threshold crossings,
  active incidents and recovery intervals stay out of the baseline.
- The source and protocol lists rank the latest interval by packet count,
  then bytes, within each class. The first 128 source MACs per class and
  interval are counted individually. The five busiest tracked sources and
  protocol labels appear with combined remainder rows. A source appearing
  after the limit can be missing from the ranking. Protocols are header
  labels, including an IP protocol or immediate IPv6 next header where
  available. Listener does not inspect application contents or identify
  a device owner.
- A stripe marks incomplete evidence. Local drops, unknown or reset drop
  counters, short Ethernet headers and lower-bound lengths make the rates in
  that interval a minimum. Missing packets can hide a storm but never invent
  one, so the interval can start or continue an alert. It cannot end one or
  join the baseline. When the original length is unavailable, only the available
  bytes count. Intervals longer than 2.5 seconds are timing gaps and stay
  blank in the graphs. Listener never fills a missing sample with zero or
  extrapolates missing packets. There is no application packet queue.
- A final interval with packets at Stop is marked partial in the CSV.
  It cannot confirm an incident or recovery. If no full sample has been
  taken yet, the table shows the partial measurements.

### Investigate a suspected storm

Thresholds are starting points for local investigation. Adjust them for
the selected port and its normal workload. These defaults have only been
checked with synthetic traffic.

| Setting | Default | Meaning |
| --- | ---: | --- |
| Packets per second | 1,000 | Observed class rate |
| Bits per second | 10,000,000 | Observed class frame bits per second |
| Share of observed packets | 50% | Class share of the local packet count |
| Minimum class packets per interval | 100 | Excludes sparse samples |
| Sustained and recovery time | 5 s | Required separately for detection and recovery |

Broadcast and multicast are evaluated independently. A class must reach
the packet minimum and at least one enabled limit in each interval for the
selected duration and at least two intervals. For the share, every packet
dropped by this computer counts as another class, and an unknown number of
drops rules the share out. Set an individual rate or share to zero to
disable it. At least one must remain enabled.

**Suspected storm** records the adapter, class, start, detection time,
measurements, limits met at detection, baseline, sources and evidence
quality. An alert confirmed while packets were being dropped gives its rates
as *at least* and names the reason. One episode stays open until all enabled
measures fall below 80% of their limits for the same duration and at least
two complete intervals. A complete empty interval counts as quiet. A timing
gap breaks both timers. Any other incomplete interval breaks the recovery
timer, and the detection timer too when it stays below the limits. An open
incident stays unresolved through gaps and at Stop. The two
classes can each have one open incident. The last 32 recovered incidents
are retained alongside them.

Look at the dominant sources, compare the time with switch counters and
check whether a scheduled transfer or multicast stream explains the change.
A threshold crossing alone cannot establish a storm or a switching loop.

### Traffic privacy and export

Only the existing receive-only handle is used. The analyser keeps bounded
counts and identifiers in memory. It requests no multicast memberships and
never stores frame payloads. After **Stop**, **Preview redacted CSV** also
includes the thresholds, recent intervals, grouped sources and protocols,
and incident records. The same MAC aliases are used across ARP and traffic
sections. Traffic can be exported even if no ARP was seen. Inspect timing
and counts before sharing the file. They can reveal usage patterns.

## Capture and lifecycle

The [Listener worker](../network/arp_listener.py) uses the exact interface
from the picker, a receive-only socket in [adapters](../network/adapters.py)
and the [Tap worker](../network/tap_listener.py) lifecycle, capture timestamps
and [drop counters](../network/tap_incidents.py). It never calls Tap's
active queries, multicast joins or [ARP Scanner](../network/arp_scanner.py).
The [decoder and observation store](../network/arp_events.py) handle
untagged Ethernet and up to two 802.1Q or 802.1ad tags. The
[page](../gui/listener_tab.py) ignores callbacks from previous runs.

The [traffic analyser](../network/listener_traffic.py) reads the same
bounded header and the original frame length. The [traffic view](../gui/listener_traffic.py)
draws immutable snapshots. No per-frame GUI callbacks are scheduled.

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
