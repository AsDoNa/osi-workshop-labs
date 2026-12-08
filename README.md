# OSI Model Workshop — Lab Files

Downloadable lab files for the **UCL CyberSoc: Hacker Café — Networking** workshop.

## Quickstart
* **Local web target (L5 & L7):** `docker compose up -d` → `http://localhost:3000` (OWASP Juice Shop)
* **Open `.pcap` files:** Use [Wireshark](https://www.wireshark.org/) or drag-and-drop into [PacketSafari](https://www.packetsafari.com/)

## Files by Layer
| Layer | Repo Files | Online Labs |
| :--- | :--- | :--- |
| **L7 — Application** | `labs/07-application/l7_http_dns.pcap` | [PortSwigger SQLi](https://portswigger.net/web-security/sql-injection/lab-login-bypass) |
| **L6 — Presentation** | `labs/06-presentation/l6_tls_vs_http.pcap`, `lookalike_domains.txt` | [BadSSL.com](https://badssl.com/) · [SEED TLS](https://seedsecuritylabs.org/Labs_20.04/Crypto/Crypto_TLS/) |
| **L5 — Session** | `labs/05-session/l5_session_cookie.pcap`, `session_lab.html` | [PortSwigger Auth](https://portswigger.net/web-security/authentication) |
| **L4 — Transport** | `labs/04-transport/l4_tcp_handshake_rst.pcap` | [TryHackMe Nmap](https://tryhackme.com/room/nmap02) · [SEED TCP/IP](https://seedsecuritylabs.org/Labs_20.04/Networking/TCP_Attacks/) |
| **L3 — Network** | `labs/03-network/l3_routing_icmp.pcap` | [SEED ICMP Redirect](https://seedsecuritylabs.org/Labs_20.04/Networking/ICMP_Redirect/) |
| **L2 — Data Link** | `labs/02-datalink/l2_arp_spoof.pcap`, `l2_wifi_deauth.pcap` | [TryHackMe Layer 2](https://tryhackme.com/room/layer2) · [SEED ARP](https://seedsecuritylabs.org/Labs_20.04/Networking/ARP_Attack/) |
| **L1 — Physical** | `labs/01-physical/wifi_scan_capture.txt` | *(Live room Wi-Fi scan)* |
