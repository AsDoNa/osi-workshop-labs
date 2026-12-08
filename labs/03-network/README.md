# Lab 03 — Network Layer (IP Routing & ICMP Redirect)

## How the Internet Works Here
Layer 3 gets your packet across the *entire internet* using **IP addresses** and **routers**. Your laptop doesn't have a map of the internet—it just follows one rule: *"If the destination isn't on my local network, hand it to my **Default Gateway**."* Each router decrements the packet's **TTL** (Time to Live) and forwards it one hop closer.

## What's Weak
Hosts blindly trust whoever claims to be their router—and IP packets don't prove their sender address is real. On an Evil Twin, the attacker *becomes* your default gateway. On a LAN, an attacker can also send a forged **ICMP Redirect** telling your laptop: *"Send traffic for that server through me instead."* (At internet scale, this same trust flaw is **BGP Hijacking**.)

## Core Lab (6 min)
1. **Your live network:** Run a quick traceroute in your terminal to watch a packet hop across real routers:
   * macOS / Linux: `traceroute -m 8 1.1.1.1`
   * Windows: `tracert -h 8 1.1.1.1`
   Notice **Hop #1**—that's your Default Gateway.
2. **Capture investigation:** Open `l3_routing_icmp.pcap`:
   * Packet 1: Victim pings `203.0.113.10` via the real gateway (`00:11:22:33:44:55`).
   * Packet 2: Inspect the **ICMP Redirect (Type 5)**—what new gateway IP does it tell the victim to use?
   * Packet 3: Compare the destination **MAC address** of Packet 3 vs. Packet 1—where is the victim's traffic going now?
   * Packet 4: Notice the returning packet's **TTL** (`54` vs. `64`)—roughly how many router hops away was the server?

## Stretch Lab
* Why are **IPv6 Rogue Router Advertisements (RA)** such a common blind spot on networks that only locked down IPv4?
* Go deeper at home: [SEED Labs — ICMP Redirect Attack Lab](https://seedsecuritylabs.org/Labs_20.04/Networking/ICMP_Redirect/).

## Progressive Hints
<details><summary>Hint 1 (Concept)</summary>ICMP Type 5 is a Redirect message telling a host to change its route for a specific destination.</details>
<details><summary>Hint 2 (Direction)</summary>Filter <code>icmp.type == 5</code> and read the "Gateway address" field inside the ICMP header.</details>
<details><summary>Hint 3 (Answer Check)</summary>Packet 2 redirects traffic for <code>203.0.113.10</code> to Evil Twin <code>192.168.50.66</code>; Packet 3 now sends to Evil Twin MAC <code>de:ad:be:ef:00:99</code>; TTL 54 implies ~10 hops from an initial TTL of 64.</details>

## Defense
* Disable accepting ICMP redirects on hosts (`net.ipv4.conf.all.accept_redirects = 0`).
* Use a **VPN** (encrypts above L3 so a rogue gateway only sees ciphertext); **RPKI** for BGP; **RA Guard** for IPv6.
