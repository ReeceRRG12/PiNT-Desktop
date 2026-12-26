# PiNT Tap

Field guide for **PiNT Desktop 2.0.1**. Open **PiNT Tap** under **Speed & AV** in the sidebar.

PiNT Tap listens at one switch port on a Dante or AES67 network and answers five questions.

- Is there one IGMP querier?
- Is there one PTP clock leader, and do its messages arrive?
- Which Dante devices are here, and are they on the clock?
- Which streams are announced, and which ones reach this port?
- Does a stream arrive without losing packets?

![PiNT Tap showing two clock leaders and no querier](overview.png)

The devices and addresses in all these pictures are fictional.

## Use it on site

1. Plug into an access port on the AV VLAN. Check that the adapter shown at the top is the right one.
2. Choose **Start listening** and allow 2 min 10 s. Queriers normally speak every 125 seconds.
3. Read the result at the top. **Streams**, **Clocks** and **Querier** hold the detail, and **Copy for IT** gives a plain summary for a ticket.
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
| Clock messages are being lost | In the last five minutes, at least five clock messages and at least 1 in 100 were sent but never reached this port | The switch ports along the path for errors and congestion, then IGMP snooping |
| No querier, clock or Dante devices heard | None of them in 2 min 10 s | Whether this port is on the AV VLAN |
| Dante clock not confirmed | One querier and one steady leader, but Dante devices also answered where no PTPv1 clock was heard. They may be on another VLAN, or in another subnet from this computer | An access port on the same VLAN as the devices, with an address in the same subnet. It can be normal with Dante Domain Manager, or if a gateway relays the names |
| No fault found at this port | One querier and one steady leader. PiNT waits 30 seconds before saying this | A port on another switch, to rule out a split network |

**AES67.** Dante uses PTPv1 and AES67 uses PTPv2, so one leader of each is normal. PiNT compares leaders only within the same PTP version, domain and VLAN. A boundary clock that repeats the same leader does not count as a second one.

**Not heard.** PiNT has seen no clock traffic from that device for at least a minute. The device may still be synced, because unicast delay requests cannot be seen from another port. Check it in Dante Controller.

## Clock delivery

Clock leaders number their Sync messages, so a gap in the numbers is a message that was sent and lost. PiNT counts these for each leader it hears. A late Sync can fill its own gap once. A duplicate cannot erase a different missing message.

![Clock messages over time, with some missing](clocks.png)

| Card | What it means |
| --- | --- |
| Steady | At most 1 message in 1,000 was missed, and none came much later than usual |
| A number missed | More than 1 in 1,000 never arrived. The card turns red above 1 in 100 |
| Uneven | Few or none were missed, but one came much later than usual. The leader may have paused |
| Steady, no priority | The messages arrive without a priority mark (DSCP). Dante hardware marks them CS7 and Dante software does not mark them, so check QoS unless a computer is leading |

The card covers the last five minutes. The bars on **Clocks** go back up to ten minutes, with one bar for every two seconds. Green means that every message arrived, amber that some were missed, and red that none arrived. PiNT works out the usual gap between messages from what it hears.

## Streams

![A stream check that found lost packets, above the announced streams](streams.png)

**Announced streams** appear while PiNT listens. Many AES67 devices and some video encoders announce their streams with SAP. The list shows each one's address, sender and format, and whether it follows a PTPv2 leader heard on the same VLAN. Some devices never announce their streams, so the list may not be complete.

**List arriving streams** counts for five seconds what already reaches this port, without asking for anything. With IGMP snooping working, a port should carry only the streams that something on it has asked for. If more than 10 Mbps arrives, the result turns amber.

**Check stream** measures one stream for ten seconds. Select a row to fill in the address, UDP port and VLAN, or enter them yourself. The picture above shows 2.0.0, before the VLAN field was added.

- Leave **Port** blank to follow the busiest port in the initial sample. Traffic on another port cannot hide an interruption at the beginning or end of the check.
- Leave **VLAN** blank to listen across VLANs. If more than one matches, PiNT asks you to choose. Enter **Untagged** or **0** for untagged traffic, or **1** to **4094** for a particular tag. Tagged checks only listen. They cannot ask a switch to forward traffic on that VLAN.
- PiNT listens for one second, then waits up to five more seconds if necessary. It sends no join or leave if it sees traffic for the group during that first second, even on another port.
- Finish or stop a PiNT Flow speed test or iPerf3 session before checking or listing streams. The same rule applies if Tap starts first. **Start listening** remains available.

| Result | What PiNT saw | What to check |
| --- | --- | --- |
| Arriving cleanly | No packets lost in ten seconds | Nothing at this port |
| Losing packets | Numbers missing from the stream | The ports along the path for errors, congestion and speed changes. If the adapter reports receive errors, try another cable first |
| The stream was interrupted | Nothing arrived for a second or more | The source, then the links between switches |
| Arriving in bursts | A gap of a quarter of a second or more, which most receivers cannot hide | The source, then how busy the links between switches are |
| Packets arrive more than once | Many repeated or late packets | A network loop, port mirroring or two paths to this port |
| Two or more devices send to this address | Different senders using the same address and port | Give each stream its own address |
| Choose a VLAN | More than one VLAN matched | Select a row or enter a VLAN before checking again |
| Could not join | The adapter rejected the join requests | The link and packet capture access |
| Nothing arrived | No matching stream reached this port | The source, UDP port and VLAN. With IGMP snooping on, this VLAN also needs a querier |
| The stream stopped | It arrived for a moment, then went quiet | The source, and that this VLAN has a querier |
| The source started again | The packet numbers jumped during the check | Try again |
| Arriving | No packet numbers that PiNT can read, so loss cannot be counted | The receiver's own error count |
| PiNT could not keep up | This computer dropped packets itself | Close other programs and try again |

- **Shared ports.** A raw video stream can fill the link while it is being checked. Use a port that carries nothing live.
- **Already here.** If the stream was arriving before PiNT asked, either a program on this computer uses it or the switch sends it to every port. PiNT then sends neither a join nor a leave.
- **Priority mark.** Dante hardware marks its audio EF (46), and [Audinate](https://audinate.com/faq/how-does-dante-use-dscp-diffserv-priority-values-when-configuring-qos) lists the others. Dante software sends no marks, so **None** is a reason to check QoS, not proof of a fault.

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

A querier cannot be asked directly. **Nudge querier**, on the **Querier** page, joins and then leaves a spare multicast group, which should make the querier check that group. An answer comes from the querier or from a switch acting for it. No answer proves nothing, because many switches keep the reply to themselves.

## What PiNT sends

- IGMPv2 joins for the PTP groups, 224.0.1.129 to 224.0.1.132, and for the groups where streams are announced, 239.255.255.255, 239.195.255.255 and 224.2.127.254. They go out at the start, after each general query and once a minute.
- An mDNS question for Dante device names. The gap between questions doubles each time.
- For a nudge only, joins and leaves for one random group in 239.253.0.0/16.
- For a stream check only, an untagged join if the group was quiet and no tagged VLAN was requested. PiNT can retry once after a second. Stop cancels the retry. PiNT sends a leave only if the adapter accepted a join.

**List arriving streams** sends nothing. PiNT does not contact devices one by one, change any settings or use Dante control messages.

**Stopping is quiet by design.** PiNT never sends a leave for the PTP or announcement groups. On a switch with fast leave, a leave can cut the clock to other devices on the same port, such as a daisy-chained amplifier. The switch normally forgets the laptop within 4 min 20 s.

## Limits

- PiNT sees one port, not the whole network.
- Use an access port. On a trunk, some adapters hide the VLAN tags, which can make separate networks look like one.
- PiNT cannot list who has joined what. A switch with IGMP snooping hides other devices' joins. Without snooping, a device can stay quiet about a group that another has just joined.
- PiNT remembers up to 64 leaders in one clock domain. If more are active, the other devices show as **Not heard**.
- PiNT cannot measure clock accuracy. **Clock delivery** shows only whether the messages arrive.
- PTPv2 and streams are checked over IPv4 multicast only. Addresses from 232.0.0.0, which need a source-specific join, cannot be checked.
- Lost packets can be counted only in streams that number them, such as RTP and MPEG-TS.
- On macOS, PiNT needs the adapter's real hardware address to send joins. macOS 27 can hide it from some apps. PiNT then uses the address built into a wired adapter, or says why it cannot start.
- Dante names are read from mDNS using service details published by the open-source [netaudio](https://github.com/chris-ritsen/network-audio-controller) project. Devices managed by Dante Domain Manager may not appear.

## Test status

The 2.0.1 checks used simulated packets, clocks and adapters, including tagged traffic and multiple ports on one group. No switch or live AV traffic was involved.

PiNT Tap has been tested offline with made-up packets. Version 1.9.0 also ran twice for three minutes on a live network with no AV equipment. It found the router's IGMP querier and correctly reported no clock and no Dante devices. In the second run, the multicast filtering check correctly picked out another computer's join. That network does not filter multicast, so the check has not been tried with IGMP snooping on.

**Streams**, **Clock delivery** and the faster packet reading behind them are new in 2.0.0. They have been tried on Windows 11 with a test clock, a test querier and two test streams on a virtual network. PiNT called the good stream clean, and counted the packets that had been held back from the other. PiNT Tap has not yet been tried on a live AV network, or with Dante equipment or a managed switch. Please check these first, on a test system rather than a live show.

1. On a healthy network, compare the leader and device list with Dante Controller.
2. Turn AES67 on for one device and confirm that a PTPv2 leader appears without a fault.
3. Turn the querier off and confirm the warning after 2 min 10 s.
4. Try a switch that supports only IGMPv2 snooping, and confirm that clock traffic arrives.
5. Share a port with a Dante device on a switch with fast leave. Choose **Stop** and confirm that its audio continues.
6. With a querier present, turn IGMP snooping on and off. **Multicast filtering** should hear joins only while it is off.
7. Check a stream that plays well and compare the rate with its receiver. Then check it on a link with known errors and compare the lost packets.
8. Turn IGMP snooping off for a moment and confirm that **List arriving streams** shows more.
