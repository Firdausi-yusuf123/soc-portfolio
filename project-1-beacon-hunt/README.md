# Project 1: Beacon hunt in a packet capture

**Data:** simulated practice capture (soc_week3_beacon_practice.pcap). No real organisation is involved.
**Tool:** Wireshark

## Summary
Host 192.168.1.25 contacted 203.0.113.50 about 15 times in roughly 14 minutes (826 seconds, 150 packets, about 9 kB), once every 58 to 60 seconds. The steady timing, small size and single destination indicate beaconing. First actions: save the evidence, isolate the computer 192.168.1.25 without powering it off, and block 203.0.113.50.

## Evidence
![Conversations](01-conversations.png)
**Screenshot 1 (Conversations).** 192.168.1.25 and 203.0.113.50 exchanged 150 packets totalling about 9 kB over 826 seconds. The other outside addresses used by 192.168.1.25 carry only 20 to 30 packets each and are also contacted by 192.168.1.40, so they are normal. Only this one is contacted by a single computer, again and again, in very small amounts.

![Beacon gaps](02-beacon-gaps.png)
**Screenshot 2 (filtered, with gaps).** The time between check-ins is about 58 to 60 seconds. This proves a beacon because the timing is steady, the packets are tiny and the destination never changes.

## Analysis
This is beaconing, not normal browsing, because of the steady timing, the very small packets, and a single internal computer repeatedly contacting a single outside address.

## MITRE ATT&CK
Tactic: Command and Control. The infected computer is checking in with the attacker's server for instructions.

## Recommended actions
1. Save the capture and logs as evidence.
2. Isolate 192.168.1.25 from the network without powering it off.
3. Block 203.0.113.50 at the firewall.
4. Investigate how 192.168.1.25 was infected and check other computers for contact with 203.0.113.50.
