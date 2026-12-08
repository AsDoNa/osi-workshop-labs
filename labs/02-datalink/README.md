# Lab 02 — Data Link Layer (MAC Addresses, ARP & 802.11 Deauth)

## How the Internet Works Here
IP is your global address, but to cross *this room's* Wi-Fi or Ethernet switch, devices use **MAC addresses** (hardware IDs).
* On wired LANs, **ARP** shouts *"Who has IP `192.168.50.1`?"* to learn the router's MAC.
* On Wi-Fi, **802.11 management frames** handle joining and leaving an access point.

## What's Weak
Local links run on the honor system: **ARP trusts whoever answers first**, and classic **Wi-Fi deauthentication frames aren't authenticated**. This is the **Evil Twin's home base**—forging a deauth frame kicks your phone off the real AP so it roams onto the rogue AP.

## Core Lab (7 min)
1. **Your live ARP cache:** Run `arp -a` in your terminal to see your own laptop's live **IP → MAC** trust table.
2. **Wired attack (`l2_arp_spoof.pcap`):**
   * Look at Packet 1 & 2: what is the *real* MAC address for gateway `192.168.50.1`?
   * Look at Packets 3–5: what unsolicited MAC address suddenly claims to own `192.168.50.1`?
3. **Wi-Fi Evil Twin (`l2_wifi_deauth.pcap`):**
   * Filter `wlan.fc.type_subtype == 0x0c` to isolate the **802.11 Deauthentication** frames.
   * Notice the Transmitter Address (`SA`/`BSSID`): the attacker forged the *real* AP's MAC (`00:11:22:33:44:55`) to kick victim `aa:bb:cc:11:22:33` offline!

## Stretch Lab
* Why is ARP spoofing much stealthier than MAC flooding on a corporate switch?
* Go deeper at home: [TryHackMe — L2 MAC Flooding & ARP Spoofing](https://tryhackme.com/room/layer2) (free) and [SEED Labs — ARP Cache Poisoning](https://seedsecuritylabs.org/Labs_20.04/Networking/ARP_Attack/).

## Progressive Hints
<details><summary>Hint 1 (Concept)</summary>In <code>l2_arp_spoof.pcap</code>, look for one IP address suddenly mapping to a brand-new MAC. In <code>l2_wifi_deauth.pcap</code>, look at 802.11 management subtype <code>0x0c</code>.</details>
<details><summary>Hint 2 (Direction)</summary>Filter <code>arp</code> in the first file, and <code>wlan.fc.type_subtype == 0x0c</code> in the second file.</details>
<details><summary>Hint 3 (Answer Check)</summary>Real gateway MAC: <code>00:11:22:33:44:55</code>; Spoofed Evil Twin MAC: <code>de:ad:be:ef:00:99</code>. The 5 Deauth frames carry Reason Code 7.</details>

## Defense
* **Wi-Fi:** **802.11w (Management Frame Protection)** / **WPA3** (authenticates deauth frames).
* **Wired:** **Dynamic ARP Inspection (DAI)** and **DHCP Snooping** on managed switches.
