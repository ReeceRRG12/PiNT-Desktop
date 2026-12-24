# PiNT Tap

Field guide for **PiNT Desktop 1.9.1**. Open **Diagnose → PiNT Tap**.

PiNT Tap listens at one switch port on a Dante or AES67 network and answers three questions.

- Is there one IGMP querier?
- Is there one PTP clock leader?
- Which Dante devices are here, and are they on the clock?

![PiNT Tap showing two clock leaders and no querier](overview.png)

The devices and addresses in this picture are fictional.

## Use it on site

1. Plug into an access port on the AV VLAN. Check that the adapter shown at the top is the right one.
2. Choose **Start listening** and allow 2 min 10 s. Queriers normally speak every 125 seconds.
3. Read the result at the top. **Clocks** and **Querier** hold the detail, and **Copy for IT** gives a plain summary for a ticket.
4. Repeat at a port on another switch. One leader at one port does not rule out a split network.

Listening carries on while you use other pages, and a dot marks PiNT Tap in the sidebar. It ends when you choose **Stop**, change adapter, lose the link or close PiNT.

## What the results mean

| Result | What PiNT saw | What to check |
| --- | --- | --- |
| Likely multicast fault | Two or more leaders stayed active in one clock domain for longer than an election takes, usually 10 seconds | IGMP snooping and the querier on this VLAN |
| No clock heard | Dante devices answered, but no clock traffic arrived within 30 seconds on their VLAN | IGMP snooping and the querier on this VLAN |
| No PTPv1 clock heard | Dante devices answered, but the only clock on the same VLAN is PTPv2, which AES67 uses | IGMP snooping and the links between switches, then the sync status in Dante Controller. This is normal if Dante Domain Manager has turned PTPv1 off |
| No querier heard | No general query in 2 min 10 s on a VLAN with a clock or nearby Dante devices. A querier on another VLAN does not count | Set up one querier if IGMP snooping is on. This is normal if snooping is off on every switch. See **Multicast filtering** below |
| The querier has stopped | Queries were heard, then went quiet for longer than a switch waits | Whether the querier is still on the network. Multicast can stop within a few minutes |
| The querier has no address | Queries came only from 0.0.0.0 | Give the querier an IP address on this VLAN |
| More than one querier | Two addresses both kept sending queries | The lowest address should win and the others should go quiet |
| Clock traffic has stopped | The leader went quiet and nothing replaced it. After five minutes PiNT lets this go if another clock on the VLAN carries on, but PTPv2 never stands in for PTPv1 | Whether the leader is still on the network, and the querier if the result names it |
| The clock leader keeps changing | Leaders started four or more times within five minutes. Those already active when PiNT started count once | IGMP snooping, then the links between switches |
| No querier, clock or Dante devices heard | None of them in 2 min 10 s | Whether this port is on the AV VLAN |
| Dante clock not confirmed | One querier and one steady leader, but Dante devices also answered where no PTPv1 clock was heard. They may be on another VLAN, or in another subnet from this computer | An access port on the same VLAN as the devices, with an address in the same subnet. It can be normal with Dante Domain Manager, or if a gateway relays the names |
| No fault found at this port | One querier and one steady leader. PiNT waits 30 seconds before saying this | A port on another switch, to rule out a split network |

**AES67.** Dante uses PTPv1 and AES67 uses PTPv2, so one leader of each is normal. PiNT compares leaders only within the same PTP version, domain and VLAN. A boundary clock that repeats the same leader does not count as a second one.

**Not heard.** PiNT has seen no clock traffic from that device for at least a minute. The device may still be synced, because unicast delay requests cannot be seen from another port. Check it in Dante Controller.

## Multicast filtering

The **Querier** page shows whether other devices' IGMP joins reach this port. A switch with IGMP snooping normally sends joins only to routers and queriers, so hearing one suggests that multicast is not being filtered between that device and this port.

| Card | What it means |
| --- | --- |
| Joins heard from 1 or more devices | Multicast from there probably reaches this port whether or not anything here asked for it. That can suit a small audio network, but it matters with a lot of multicast or with video encoders |
| No IGMPv2 joins heard | Normal with snooping on, but not proof of it. There may have been no joins to hear, or only IGMPv3 ones |
| No joins heard lately | None for 4 min 20 s. If a querier is still asking, filtering may have started, for example because someone has just turned snooping on |

- The result covers only the path between the devices named and this port. Another switch may still be filtering.
- A port that the switch treats as a router port hears joins even with snooping on. So does a laptop that shares a small unmanaged switch with the device named.
- PiNT leaves out joins that prove nothing: its own, those from virtual machines, those with no source address, IGMPv3 joins, and any for 224.0.0.x or groups that share its hardware addresses.

## Nudge querier

A querier cannot be asked directly. **Nudge querier** joins and then leaves a spare multicast group, which should make the querier check that group. An answer comes from the querier or from a switch acting for it. No answer proves nothing, because many switches keep the reply to themselves.

## What PiNT sends

- IGMPv2 joins for the PTP groups, 224.0.1.129 to 224.0.1.132. They go out at the start, after each general query and once a minute.
- An mDNS question for Dante device names. The gap between questions doubles each time.
- For a nudge only, joins and leaves for one random group in 239.253.0.0/16.

PiNT does not contact devices one by one, change any settings or use Dante control messages.

**Stopping is quiet by design.** PiNT never sends a leave for the PTP groups. On a switch with fast leave, a leave can cut the clock to other devices on the same port, such as a daisy-chained amplifier. The switch normally forgets the laptop within 4 min 20 s.

## Limits

- PiNT sees one port, not the whole network.
- Use an access port. On a trunk, some adapters hide the VLAN tags, which can make separate networks look like one.
- PiNT cannot list who has joined what. A switch with IGMP snooping hides other devices' joins. Without snooping, a device can stay quiet about a group that another has just joined.
- PiNT remembers up to 64 leaders in one clock domain. If more are active, the other devices show as **Not heard**.
- PiNT cannot measure clock accuracy.
- PTPv2 is checked over IPv4 multicast only.
- Dante names are read from mDNS using service details published by the open-source [netaudio](https://github.com/chris-ritsen/network-audio-controller) project. Devices managed by Dante Domain Manager may not appear.

## Test status

PiNT Tap has been tested offline with made-up packets, and in two three-minute runs on a live network with no AV equipment. It found the router's IGMP querier and correctly reported no clock and no Dante devices. In the second run, the multicast filtering check correctly picked out another computer's join. That network does not filter multicast, so the check has not been tried with IGMP snooping on. PiNT Tap has not yet been tried with Dante equipment, a managed switch or Windows. Please check these first, on a test system rather than a live show.

1. On a healthy network, compare the leader and device list with Dante Controller.
2. Turn AES67 on for one device and confirm that a PTPv2 leader appears without a fault.
3. Turn the querier off and confirm the warning after 2 min 10 s.
4. Try a switch that supports only IGMPv2 snooping, and confirm that clock traffic arrives.
5. Share a port with a Dante device on a switch with fast leave. Choose **Stop** and confirm that its audio continues.
6. With a querier present, turn IGMP snooping on and off. **Multicast filtering** should hear joins only while it is off.
