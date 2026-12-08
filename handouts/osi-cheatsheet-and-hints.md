# OSI Model Workshop — 1-Page Cheat Sheet & Progressive Hint Cards

## The 7 Layers at a Glance (Tracing One Password)

| # | Layer | The Networking Job | The Trust Flaw | Evil Twin / Classic Break | Key Defense |
| :-: | :--- | :--- | :--- | :--- | :--- |
| **7** | **Application** | HTTP requests & DNS lookups | Trusts DNS answers, input & UI | DNS Spoofing, Fake Portal, SQLi | DNSSEC/DoH, Input Validation, FIDO2 |
| **6** | **Presentation** | Encoding & TLS encryption | Encryption can be downgraded/faked | SSL Stripping, Unicode Homographs | HSTS Preloading, ECH, Cert Validation |
| **5** | **Session** | Cookies/tokens keep you logged in | Whoever holds the cookie *is* you | Session Cookie Hijacking, CSRF | `Secure`, `HttpOnly`, `SameSite` |
| **4** | **Transport** | Ports & TCP 3-way handshake | Trusts flags & sequence numbers | Forged TCP RST, SYN Flood | SYN Cookies, Rate Limiting, TLS |
| **3** | **Network** | IP addressing & hop-by-hop routing | Hosts trust their Default Gateway | Rogue Gateway, ICMP Redirect, BGP | VPN, Disable Redirects, RPKI |
| **2** | **Data Link** | Local-hop MACs, ARP, 802.11 | Local links run on the honor system | 802.11 Deauth, ARP Spoofing | 802.11w / WPA3, Switch DAI |
| **1** | **Physical** | Radio waves, voltage, light | Broadcast medium; strongest signal wins | Stronger RSSI, Jamming, BadUSB | Physical Security, 802.1X, E2E Crypto |

---

## Quick Wireshark / Pcap Filter Reference
* **L7:** `dns` or `http.request.method == "POST"`
* **L6:** `http` vs. `tls` (`tls.handshake.extensions_server_name` for SNI)
* **L5:** `http.cookie`
* **L4:** `tcp.flags.reset == 1` or `tcp.flags.syn == 1 && tcp.flags.ack == 0`
* **L3:** `icmp.type == 5` (ICMP Redirect)
* **L2:** `arp` or `wlan.fc.type_subtype == 0x0c` (802.11 Deauth)

---

## Capstone Challenge: "Pick Two Layers to Save the Password"
The Evil Twin chain you saw today:
> `L1 Stronger Signal` → `L2 Deauth + Rogue AP` → `L3 Rogue Gateway` → `L6 SSL Strip` → `L5/L7 Stolen Cookie & Password`

1. You have budget to harden **only two layers**. Which two break the chain?
2. If you only hardened **one**, how could an attacker still get around you?
