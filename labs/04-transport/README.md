# Lab 04 — Transport Layer (TCP Handshake, Ports & RST/SYN Flood)

## How the Internet Works Here
Layer 4 delivers data reliably between specific **apps** using **port numbers** (`:80` HTTP, `:443` HTTPS, `:53` DNS). **TCP** chops large messages into numbered segments and opens every connection with a **3-way handshake** (`SYN` → `SYN-ACK` → `ACK`). *(By contrast, **UDP** skips the handshake for speed—used in video calls and DNS.)*

## What's Weak
TCP trusts packet flags and sequence numbers. An attacker on the path (like an Evil Twin) can inject a forged **TCP RST** to kill your active connection, or flood a server with half-open **SYN** packets to exhaust its connection table.

## Core Lab (6 min)
Open `l4_tcp_handshake_rst.pcap`:
1. Look at packets 1–3: trace the **3-way handshake** (`SYN`, `SYN-ACK`, `ACK`) and note the client port vs. server port.
2. Look at packet 4: what TCP flag tore down the connection, and whose **source MAC address** actually sent it?
3. Filter `tcp.flags.syn == 1 && tcp.flags.ack == 0` to spot the **SYN flood** burst. Notice the rotating spoofed source IPs (`198.51.100.x`) targeting port 80.

## Stretch Lab
* Explain how **SYN cookies** allow a server to survive a SYN flood without allocating memory for half-open connections.
* Go deeper at home: [SEED Labs — TCP/IP Attack Lab](https://seedsecuritylabs.org/Labs_20.04/Networking/TCP_Attacks/).

## Progressive Hints
<details><summary>Hint 1 (Concept)</summary>Check the TCP Flags field (SYN, ACK, RST) and compare Ethernet source MACs between packet 2 (real gateway) and packet 4 (attacker).</details>
<details><summary>Hint 2 (Direction)</summary>Use <code>tcp.flags.reset == 1</code> to isolate the forged reset, and <code>tcp.flags.syn == 1 && tcp.flags.ack == 0</code> for the SYN flood.</details>
<details><summary>Hint 3 (Answer Check)</summary>Packet 4 is a forged <code>RST</code> from Evil Twin MAC <code>de:ad:be:ef:00:99</code>; packets 5–16 are a 12-packet SYN flood to <code>203.0.113.10:80</code>.</details>

## Defense
* **SYN cookies** and rate limiting on servers/firewalls.
* **TLS / IPsec / VPN** to prevent off-path or on-path session injection.
