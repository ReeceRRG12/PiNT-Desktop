# PiNT Desktop 2.1.1

This release fixes nine faults found in a full review of the code.

## Port ID

- Capture in promiscuous mode again, as releases before 2.0.9 did. Some
  network cards only accept the multicast groups a computer has joined, so
  they could discard LLDP, CDP and FDP before PiNT saw them. The capture
  filter still admits only these protocols.
- Keep an LLDP or CDP announcement when one optional field is damaged or
  unusual. LLDP no longer needs an end marker, names can end in NULs, and
  an odd management address or vendor field is left out instead of hiding
  the whole switch.
- Show every management address when a switch advertises several, such as
  a loopback and a VLAN address. Choose one on the IP card for SSH, Telnet,
  HTTP and HTTPS. Copy and the session exports list them all.
- Open SSH and Telnet on Windows PCs where User Account Control is off, or
  where you are signed in as the built-in Administrator. The client runs as
  administrator there, like everything else on that desktop. On other PCs
  it still opens without administrator rights.

## PiNT Listener

- Flag a broadcast or multicast storm that is too fast to capture in full.
  Packets dropped by the computer make a rate a minimum, so they no longer
  prevent an alert. The alert then says *at least* and gives the reason.
  Incomplete intervals still cannot end an alert or join the quiet baseline.
- Read about five times as many packets a second before dropping any.
- Keep finding possible duplicate addresses in long runs. Ordinary drift
  between the computer's clocks used to stop these checks after a few minutes.
- The redacted CSV adds the capture quality at detection to each incident.

## PiNT Tap

- Distrust only the few seconds around a packet that the computer dropped.
  One dropped packet used to hide lost clock messages, a stopped querier and
  a second querier for the rest of the run.

## SNMP Query

- Walk large switches and stacks in full. WALK allows 25,000 rows or five
  minutes, up from 1,024 rows or one minute. At the row limit it reports an
  incomplete table only if another row follows.
- Show, sort and clear a table of that size without freezing the window.

## PiNT Flow

- iPerf3 and AV tests follow the same offline hold. `PINT_FLOW_OFFLINE` now
  counts as set for any value except `0`, `false`, `no`, `off` or blank,
  including a `1` followed by a space.

## Verification limits

Checks used synthetic frames, simulated adapters, fake clocks and fake
Windows calls. Port ID has not been compared with an earlier release on a
physical switch. Storm rates were simulated, not captured from a network.
Opening a terminal on an elevated Windows desktop has not been tried on a
Windows PC, and no SNMP device of this size was available.
