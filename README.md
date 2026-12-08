# How the Internet Works (and How to Break It) — OSI Model Workshop Labs

A **2-hour, zero-VM-setup hands-on workshop** walking down the 7 layers of the OSI model. We trace a single password entry from browser to radio waves, learning **the job each layer does to make the internet work**, and using a **physical Evil Twin** to expose the trust flaw at every layer.

---

## Quickstart (Zero Installs Required)
1. **Download or clone this repo:**
   ```bash
   git clone <your-repo-url>
   cd osi-workshop-labs
   ```
2. **To open `.pcap` files:** Use [Wireshark](https://www.wireshark.org/) locally **or** drag-and-drop any `.pcap` directly into a free browser viewer like [PacketSafari](https://www.packetsafari.com/) (no install needed).
3. *(Optional — facilitators)* Regenerate all synthetic `.pcap` files at any time with pure Python 3:
   ```bash
   python3 scripts/generate_pcaps.py
   ```

---

## The 7 Downloadable Labs (2-Hour Run of Show)

| Time | Layer | How It Works | Downloadable Lab | External Online Lab (Go Deeper) |
| :--- | :--- | :--- | :--- | :--- |
| **0:00–0:12** | *Intro* | Live Evil Twin hook + OSI encapsulation | *(Facilitator live demo)* | — |
| **0:12–0:25** | **L7 — Application** | DNS & HTTP requests | [`labs/07-application`](labs/07-application/README.md) (`l7_http_dns.pcap`) | [PortSwigger SQLi (Free)](https://portswigger.net/web-security/sql-injection/lab-login-bypass) |
| **0:25–0:37** | **L6 — Presentation** | Encoding & TLS encryption | [`labs/06-presentation`](labs/06-presentation/README.md) (`l6_tls_vs_http.pcap`, `lookalike_domains.txt`) | [SEED TLS/PKI Lab (Free)](https://seedsecuritylabs.org/Labs_20.04/Crypto/Crypto_TLS/) |
| **0:37–0:49** | **L5 — Session** | Cookies & session state | [`labs/05-session`](labs/05-session/README.md) (`l5_session_cookie.pcap`, `session_lab.html`) | [PortSwigger Auth Labs (Free)](https://portswigger.net/web-security/authentication) |
| **0:49–0:54** | *Break* | 5-minute stretch break | — | — |
| **0:54–1:07** | **L4 — Transport** | TCP handshake, ports, RST/SYN | [`labs/04-transport`](labs/04-transport/README.md) (`l4_tcp_handshake_rst.pcap`) | [SEED TCP/IP Attacks (Free)](https://seedsecuritylabs.org/Labs_20.04/Networking/TCP_Attacks/) |
| **1:07–1:19** | **L3 — Network** | IP addresses, routers, ICMP | [`labs/03-network`](labs/03-network/README.md) (`l3_routing_icmp.pcap` + `traceroute`) | [SEED ICMP Redirect (Free)](https://seedsecuritylabs.org/Labs_20.04/Networking/ICMP_Redirect/) |
| **1:19–1:34** | **L2 — Data Link** | MACs, ARP, 802.11 Deauth | [`labs/02-datalink`](labs/02-datalink/README.md) (`l2_arp_spoof.pcap`, `l2_wifi_deauth.pcap`) | [TryHackMe Layer 2 (Free)](https://tryhackme.com/room/layer2) |
| **1:34–1:44** | **L1 — Physical** | Radio (RSSI), copper, fibre | [`labs/01-physical`](labs/01-physical/README.md) (`wifi_scan_capture.txt` + Wi-Fi scan) | *(Physical hardware / SDR)* |
| **1:44–1:55** | *Capstone* | "Pick 2 Layers to Save the Password" | [`handouts/osi-cheatsheet-and-hints.md`](handouts/osi-cheatsheet-and-hints.md) | — |
| **1:55–2:00** | *Wrap-Up* | 60-sec full-stack replay | — | — |

---

## Safety & Ethics
* All `.pcap` files in this repository are **100% synthetic** using RFC 1918 / RFC 5737 documentation IP addresses.
* During the live Evil Twin demo, transmit **only** on your own isolated lab access point at low radio power, targeting only your own demo device and non-HSTS lab login app.
