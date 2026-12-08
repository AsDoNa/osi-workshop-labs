#!/usr/bin/env python3
"""
Generates synthetic, Wireshark-ready educational .pcap files for the
2-hour OSI Model Workshop ("How the Internet Works & How to Break It").

Pure Python standard library — no external dependencies required.
All traffic is synthetic and uses RFC 1918 / RFC 5737 documentation addresses.
"""
from __future__ import annotations

import os
import struct
import time

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LABS_DIR = os.path.join(BASE_DIR, "labs")

# Link-layer header types (DLT)
DLT_EN10MB = 1       # Ethernet
DLT_IEEE802_11 = 105 # Raw IEEE 802.11


def write_pcap(path: str, packets: list[tuple[float, bytes]], linktype: int = DLT_EN10MB) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        # Global header: magic, v2.4, thiszone=0, sigfigs=0, snaplen=65535, network=linktype
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for ts, data in packets:
            sec = int(ts)
            usec = int((ts - sec) * 1_000_000)
            f.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
            f.write(data)


def mac_bytes(mac: str) -> bytes:
    return bytes(int(x, 16) for x in mac.split(":"))


def ip_bytes(ip: str) -> bytes:
    return bytes(int(x) for x in ip.split("."))


def checksum(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data)//2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def eth_frame(dst_mac: str, src_mac: str, ethertype: int, payload: bytes) -> bytes:
    return mac_bytes(dst_mac) + mac_bytes(src_mac) + struct.pack("!H", ethertype) + payload


def ipv4_packet(src_ip: str, dst_ip: str, proto: int, payload: bytes, ttl: int = 64, ident: int = 1) -> bytes:
    total_len = 20 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, ident, 0x4000, ttl, proto, 0,
        ip_bytes(src_ip), ip_bytes(dst_ip),
    )
    csum = checksum(header)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, ident, 0x4000, ttl, proto, csum,
        ip_bytes(src_ip), ip_bytes(dst_ip),
    )
    return header + payload


def udp_segment(src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    hdr = struct.pack("!HHHH", src_port, dst_port, length, 0)
    pseudo = struct.pack("!4s4sBBH", ip_bytes(src_ip), ip_bytes(dst_ip), 0, 17, length)
    csum = checksum(pseudo + hdr + payload) or 0xFFFF
    return struct.pack("!HHHH", src_port, dst_port, length, csum) + payload


def tcp_segment(
    src_ip: str, dst_ip: str, src_port: int, dst_port: int,
    seq: int, ack: int, flags: int, payload: bytes = b"", window: int = 64240
) -> bytes:
    offset_res = (5 << 4)
    hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, ack, offset_res, flags, window, 0, 0)
    pseudo = struct.pack("!4s4sBBH", ip_bytes(src_ip), ip_bytes(dst_ip), 0, 6, len(hdr) + len(payload))
    csum = checksum(pseudo + hdr + payload)
    hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, ack, offset_res, flags, window, csum, 0)
    return hdr + payload


def dns_encode_name(name: str) -> bytes:
    out = b""
    for label in name.strip(".").split("."):
        b = label.encode("ascii")
        out += bytes([len(b)]) + b
    return out + b"\x00"


def dns_query(txid: int, domain: str) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    q = dns_encode_name(domain) + struct.pack("!HH", 1, 1)  # Type A, Class IN
    return hdr + q


def dns_response(txid: int, domain: str, answer_ip: str, ttl: int = 60) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    q = dns_encode_name(domain) + struct.pack("!HH", 1, 1)
    # Name pointer to offset 12 (0xC00C), Type A, Class IN, TTL, RDLENGTH 4, IP
    ans = struct.pack("!HHHLH4s", 0xC00C, 1, 1, ttl, 4, ip_bytes(answer_ip))
    return hdr + q + ans


def arp_packet(op: int, sha: str, spa: str, tha: str, tpa: str) -> bytes:
    return struct.pack(
        "!HHBBH6s4s6s4s",
        1, 0x0800, 6, 4, op,
        mac_bytes(sha), ip_bytes(spa), mac_bytes(tha), ip_bytes(tpa),
    )


def icmp_packet(icmp_type: int, code: int, rest_of_header: bytes, payload: bytes) -> bytes:
    raw = struct.pack("!BBH", icmp_type, code, 0) + rest_of_header + payload
    csum = checksum(raw)
    return struct.pack("!BBH", icmp_type, code, csum) + rest_of_header + payload


def tls_client_hello(sni: str) -> bytes:
    """Builds a minimal valid TLS 1.2 ClientHello with an SNI extension."""
    sni_bytes = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(sni_bytes)) + sni_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    extensions = struct.pack("!H", len(ext_sni)) + ext_sni

    client_version = b"\x03\x03"  # TLS 1.2
    random_bytes = bytes(range(32))
    session_id = b"\x00"
    cipher_suites = struct.pack("!HH", 2, 0x1301)  # TLS_AES_128_GCM_SHA256
    compression = b"\x01\x00"

    body = client_version + random_bytes + session_id + cipher_suites + compression + extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record


# TCP Flags
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10

# Lab network identities
VICTIM_MAC = "aa:bb:cc:11:22:33"
VICTIM_IP = "192.168.50.101"

REAL_GW_MAC = "00:11:22:33:44:55"
REAL_GW_IP = "192.168.50.1"

EVIL_MAC = "de:ad:be:ef:00:99"
EVIL_IP = "192.168.50.66"

BANK_IP = "203.0.113.10"  # RFC 5737 documentation IP
T0 = 1765200000.0         # Fixed workshop timestamp


def build_l7_http_dns():
    pkts = []
    t = T0
    # 1. DNS query for login.workshop.lab
    q = dns_query(0x1A2B, "login.workshop.lab")
    pkts.append((t, eth_frame(EVIL_MAC, VICTIM_MAC, 0x0800, ipv4_packet(VICTIM_IP, REAL_GW_IP, 17, udp_segment(VICTIM_IP, REAL_GW_IP, 53120, 53, q), ident=1))))
    t += 0.012
    # 2. Spoofed DNS response pointing login.workshop.lab to the Evil Twin (192.168.50.66)
    r = dns_response(0x1A2B, "login.workshop.lab", EVIL_IP, ttl=30)
    pkts.append((t, eth_frame(VICTIM_MAC, EVIL_MAC, 0x0800, ipv4_packet(REAL_GW_IP, VICTIM_IP, 17, udp_segment(REAL_GW_IP, VICTIM_IP, 53, 53120, r), ident=2))))
    t += 0.050

    # 3. TCP handshake + HTTP POST login
    sport, dport = 51420, 80
    pkts.append((t, eth_frame(EVIL_MAC, VICTIM_MAC, 0x0800, ipv4_packet(VICTIM_IP, EVIL_IP, 6, tcp_segment(VICTIM_IP, EVIL_IP, sport, dport, 1000, 0, SYN), ident=3))))
    t += 0.005
    pkts.append((t, eth_frame(VICTIM_MAC, EVIL_MAC, 0x0800, ipv4_packet(EVIL_IP, VICTIM_IP, 6, tcp_segment(EVIL_IP, VICTIM_IP, dport, sport, 5000, 1001, SYN | ACK), ident=4))))
    t += 0.004
    pkts.append((t, eth_frame(EVIL_MAC, VICTIM_MAC, 0x0800, ipv4_packet(VICTIM_IP, EVIL_IP, 6, tcp_segment(VICTIM_IP, EVIL_IP, sport, dport, 1001, 5001, ACK), ident=5))))
    t += 0.020

    body = b"username=alice&password=Summer2026!Coffee"
    http_post = (
        b"POST /login HTTP/1.1\r\n"
        b"Host: login.workshop.lab\r\n"
        b"User-Agent: WorkshopBrowser/1.0\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        + f"Content-Length: {len(body)}\r\n\r\n".encode()
        + body
    )
    pkts.append((t, eth_frame(EVIL_MAC, VICTIM_MAC, 0x0800, ipv4_packet(VICTIM_IP, EVIL_IP, 6, tcp_segment(VICTIM_IP, EVIL_IP, sport, dport, 1001, 5001, PSH | ACK, http_post), ident=6))))
    t += 0.015

    http_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/html\r\n"
        b"Set-Cookie: session_id=ws_alice_9f83c2a1; Path=/\r\n"
        b"Content-Length: 29\r\n\r\n"
        b"<h1>Welcome back, Alice!</h1>"
    )
    pkts.append((t, eth_frame(VICTIM_MAC, EVIL_MAC, 0x0800, ipv4_packet(EVIL_IP, VICTIM_IP, 6, tcp_segment(EVIL_IP, VICTIM_IP, dport, sport, 5001, 1001 + len(http_post), PSH | ACK, http_resp), ident=7))))

    write_pcap(os.path.join(LABS_DIR, "07-application", "l7_http_dns.pcap"), pkts)


def build_l6_tls_vs_http():
    pkts = []
    t = T0
    # Part A: SSL-stripped cleartext HTTP login
    sport, dport = 52100, 80
    pkts.append((t, eth_frame(EVIL_MAC, VICTIM_MAC, 0x0800, ipv4_packet(VICTIM_IP, BANK_IP, 6, tcp_segment(VICTIM_IP, BANK_IP, sport, dport, 2000, 0, SYN), ident=10))))
    t += 0.01
    pkts.append((t, eth_frame(VICTIM_MAC, EVIL_MAC, 0x0800, ipv4_packet(BANK_IP, VICTIM_IP, 6, tcp_segment(BANK_IP, VICTIM_IP, dport, sport, 7000, 2001, SYN | ACK), ident=11))))
    t += 0.01
    pkts.append((t, eth_frame(EVIL_MAC, VICTIM_MAC, 0x0800, ipv4_packet(VICTIM_IP, BANK_IP, 6, tcp_segment(VICTIM_IP, BANK_IP, sport, dport, 2001, 7001, ACK), ident=12))))
    t += 0.02
    body = b"username=alice&password=SSL_Stripped_Password42"
    http_post = (
        b"POST /signin HTTP/1.1\r\n"
        b"Host: portal.workshop.lab\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        + f"Content-Length: {len(body)}\r\n\r\n".encode()
        + body
    )
    pkts.append((t, eth_frame(EVIL_MAC, VICTIM_MAC, 0x0800, ipv4_packet(VICTIM_IP, BANK_IP, 6, tcp_segment(VICTIM_IP, BANK_IP, sport, dport, 2001, 7001, PSH | ACK, http_post), ident=13))))

    # Part B: Encrypted TLS connection to secure.bank.example (SNI visible, payload encrypted)
    t += 0.50
    sport2, dport2 = 52101, 443
    pkts.append((t, eth_frame(EVIL_MAC, VICTIM_MAC, 0x0800, ipv4_packet(VICTIM_IP, BANK_IP, 6, tcp_segment(VICTIM_IP, BANK_IP, sport2, dport2, 3000, 0, SYN), ident=14))))
    t += 0.01
    pkts.append((t, eth_frame(VICTIM_MAC, EVIL_MAC, 0x0800, ipv4_packet(BANK_IP, VICTIM_IP, 6, tcp_segment(BANK_IP, VICTIM_IP, dport2, sport2, 8000, 3001, SYN | ACK), ident=15))))
    t += 0.01
    pkts.append((t, eth_frame(EVIL_MAC, VICTIM_MAC, 0x0800, ipv4_packet(VICTIM_IP, BANK_IP, 6, tcp_segment(VICTIM_IP, BANK_IP, sport2, dport2, 3001, 8001, ACK), ident=16))))
    t += 0.02
    ch = tls_client_hello("secure.bank.example")
    pkts.append((t, eth_frame(EVIL_MAC, VICTIM_MAC, 0x0800, ipv4_packet(VICTIM_IP, BANK_IP, 6, tcp_segment(VICTIM_IP, BANK_IP, sport2, dport2, 3001, 8001, PSH | ACK, ch), ident=17))))
    t += 0.03
    # Synthetic TLS Application Data record (encrypted ciphertext)
    fake_ciphertext = b"\x17\x03\x03" + struct.pack("!H", 32) + bytes((i * 37 + 11) % 256 for i in range(32))
    pkts.append((t, eth_frame(EVIL_MAC, VICTIM_MAC, 0x0800, ipv4_packet(VICTIM_IP, BANK_IP, 6, tcp_segment(VICTIM_IP, BANK_IP, sport2, dport2, 3001 + len(ch), 8001, PSH | ACK, fake_ciphertext), ident=18))))

    write_pcap(os.path.join(LABS_DIR, "06-presentation", "l6_tls_vs_http.pcap"), pkts)


def build_l5_session():
    pkts = []
    t = T0
    sport, dport = 53010, 80
    pkts.append((t, eth_frame(EVIL_MAC, VICTIM_MAC, 0x0800, ipv4_packet(VICTIM_IP, BANK_IP, 6, tcp_segment(VICTIM_IP, BANK_IP, sport, dport, 100, 0, SYN), ident=20))))
    t += 0.01
    pkts.append((t, eth_frame(VICTIM_MAC, EVIL_MAC, 0x0800, ipv4_packet(BANK_IP, VICTIM_IP, 6, tcp_segment(BANK_IP, VICTIM_IP, dport, sport, 200, 101, SYN | ACK), ident=21))))
    t += 0.01
    pkts.append((t, eth_frame(EVIL_MAC, VICTIM_MAC, 0x0800, ipv4_packet(VICTIM_IP, BANK_IP, 6, tcp_segment(VICTIM_IP, BANK_IP, sport, dport, 101, 201, ACK), ident=22))))
    t += 0.02

    # Authenticated request carrying stolen session cookie
    req = (
        b"GET /account/balance HTTP/1.1\r\n"
        b"Host: portal.workshop.lab\r\n"
        b"Cookie: session_id=ADMIN_SESSION_7741B\r\n\r\n"
    )
    pkts.append((t, eth_frame(EVIL_MAC, VICTIM_MAC, 0x0800, ipv4_packet(VICTIM_IP, BANK_IP, 6, tcp_segment(VICTIM_IP, BANK_IP, sport, dport, 101, 201, PSH | ACK, req), ident=23))))
    t += 0.02
    resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 44\r\n\r\n"
        b'{"user":"alice","role":"admin","balance":9500}'
    )
    pkts.append((t, eth_frame(VICTIM_MAC, EVIL_MAC, 0x0800, ipv4_packet(BANK_IP, VICTIM_IP, 6, tcp_segment(BANK_IP, VICTIM_IP, dport, sport, 201, 101 + len(req), PSH | ACK, resp), ident=24))))

    write_pcap(os.path.join(LABS_DIR, "05-session", "l5_session_cookie.pcap"), pkts)


def build_l4_transport():
    pkts = []
    t = T0
    sport, dport = 54000, 443
    # Normal 3-way handshake
    pkts.append((t, eth_frame(REAL_GW_MAC, VICTIM_MAC, 0x0800, ipv4_packet(VICTIM_IP, BANK_IP, 6, tcp_segment(VICTIM_IP, BANK_IP, sport, dport, 10000, 0, SYN), ident=30))))
    t += 0.015
    pkts.append((t, eth_frame(VICTIM_MAC, REAL_GW_MAC, 0x0800, ipv4_packet(BANK_IP, VICTIM_IP, 6, tcp_segment(BANK_IP, VICTIM_IP, dport, sport, 20000, 10001, SYN | ACK), ident=31))))
    t += 0.010
    pkts.append((t, eth_frame(REAL_GW_MAC, VICTIM_MAC, 0x0800, ipv4_packet(VICTIM_IP, BANK_IP, 6, tcp_segment(VICTIM_IP, BANK_IP, sport, dport, 10001, 20001, ACK), ident=32))))
    t += 0.050
    # Forged TCP RST tearing down the connection
    pkts.append((t, eth_frame(VICTIM_MAC, EVIL_MAC, 0x0800, ipv4_packet(BANK_IP, VICTIM_IP, 6, tcp_segment(BANK_IP, VICTIM_IP, dport, sport, 20001, 10001, RST), ident=33))))

    # Small educational SYN flood burst (12 half-open SYNs from different spoofed source ports)
    t += 0.30
    for i in range(12):
        spoof_ip = f"198.51.100.{10 + i}"
        pkts.append((t, eth_frame(REAL_GW_MAC, EVIL_MAC, 0x0800, ipv4_packet(spoof_ip, BANK_IP, 6, tcp_segment(spoof_ip, BANK_IP, 40000 + i, 80, 90000 + i, 0, SYN), ident=40 + i))))
        t += 0.002

    write_pcap(os.path.join(LABS_DIR, "04-transport", "l4_tcp_handshake_rst.pcap"), pkts)


def build_l3_network():
    pkts = []
    t = T0
    # 1. Victim sends ICMP Echo Request to 203.0.113.10 via Real Gateway
    echo_req = icmp_packet(8, 0, struct.pack("!HH", 1, 1), b"osi-workshop-ping")
    ip_orig = ipv4_packet(VICTIM_IP, BANK_IP, 1, echo_req, ttl=64, ident=50)
    pkts.append((t, eth_frame(REAL_GW_MAC, VICTIM_MAC, 0x0800, ip_orig)))
    t += 0.015

    # 2. ICMP Redirect (Type 5, Code 1: Redirect for Host) telling victim to route via Evil Twin (192.168.50.66)
    # Payload of ICMP Redirect = original IP header (20 bytes) + first 8 bytes of original datagram
    redir = icmp_packet(5, 1, ip_bytes(EVIL_IP), ip_orig[:28])
    pkts.append((t, eth_frame(VICTIM_MAC, EVIL_MAC, 0x0800, ipv4_packet(REAL_GW_IP, VICTIM_IP, 1, redir, ttl=64, ident=51))))
    t += 0.025

    # 3. Victim's next Echo Request now sent to Evil Twin's MAC!
    echo_req2 = icmp_packet(8, 0, struct.pack("!HH", 1, 2), b"osi-workshop-ping-rerouted")
    pkts.append((t, eth_frame(EVIL_MAC, VICTIM_MAC, 0x0800, ipv4_packet(VICTIM_IP, BANK_IP, 1, echo_req2, ttl=64, ident=52))))
    t += 0.010

    # 4. Echo Reply returning with lower TTL (54) showing hops across the internet
    echo_rep = icmp_packet(0, 0, struct.pack("!HH", 1, 2), b"osi-workshop-ping-rerouted")
    pkts.append((t, eth_frame(VICTIM_MAC, EVIL_MAC, 0x0800, ipv4_packet(BANK_IP, VICTIM_IP, 1, echo_rep, ttl=54, ident=53))))

    write_pcap(os.path.join(LABS_DIR, "03-network", "l3_routing_icmp.pcap"), pkts)


def build_l2_datalink():
    # A: ARP Spoofing pcap
    arp_pkts = []
    t = T0
    # 1. Normal ARP Request: Who has 192.168.50.1? Tell 192.168.50.101
    arp_pkts.append((t, eth_frame("ff:ff:ff:ff:ff:ff", VICTIM_MAC, 0x0806, arp_packet(1, VICTIM_MAC, VICTIM_IP, "00:00:00:00:00:00", REAL_GW_IP))))
    t += 0.005
    # 2. Legitimate ARP Reply from Real Gateway
    arp_pkts.append((t, eth_frame(VICTIM_MAC, REAL_GW_MAC, 0x0806, arp_packet(2, REAL_GW_MAC, REAL_GW_IP, VICTIM_MAC, VICTIM_IP))))
    t += 1.200
    # 3. Unsolicited (Spoofed) ARP Replies from Evil Twin claiming to be 192.168.50.1
    for _ in range(3):
        arp_pkts.append((t, eth_frame(VICTIM_MAC, EVIL_MAC, 0x0806, arp_packet(2, EVIL_MAC, REAL_GW_IP, VICTIM_MAC, VICTIM_IP))))
        t += 0.500

    write_pcap(os.path.join(LABS_DIR, "02-datalink", "l2_arp_spoof.pcap"), arp_pkts, DLT_EN10MB)

    # B: 802.11 Wi-Fi Deauth pcap (Raw IEEE 802.11 frames)
    wifi_pkts = []
    t = T0
    real_bssid = mac_bytes(REAL_GW_MAC)
    victim_sta = mac_bytes(VICTIM_MAC)
    bcast = mac_bytes("ff:ff:ff:ff:ff:ff")

    # 1. Normal 802.11 Beacon frame from Real AP (type=0, subtype=8 -> 0x80 0x00)
    ssid = b"Workshop_Guest_WiFi"
    beacon_body = (
        struct.pack("<QHH", 12345678, 100, 0x0411)  # timestamp, beacon interval, capability (ESS+Privacy)
        + bytes([0, len(ssid)]) + ssid              # Tag 0: SSID
        + bytes([3, 1, 6])                          # Tag 3: DS Parameter Set (Channel 6)
    )
    beacon = struct.pack("<HH", 0x0080, 0) + bcast + real_bssid + real_bssid + struct.pack("<H", 0x0010) + beacon_body
    wifi_pkts.append((t, beacon))
    t += 0.102

    # 2. 5 forged 802.11 Deauthentication frames (type=0, subtype=12 -> 0xC0 0x00), Reason Code 7 (Class 3 frame from nonassociated STA)
    for seq in range(5):
        deauth = (
            struct.pack("<HH", 0x00C0, 314)
            + victim_sta       # Addr1: Receiver (Victim)
            + real_bssid       # Addr2: Transmitter (Spoofed Real AP!)
            + real_bssid       # Addr3: BSSID
            + struct.pack("<H", (seq + 2) << 4)
            + struct.pack("<H", 7)  # Reason code 7
        )
        wifi_pkts.append((t, deauth))
        t += 0.010

    write_pcap(os.path.join(LABS_DIR, "02-datalink", "l2_wifi_deauth.pcap"), wifi_pkts, DLT_IEEE802_11)


if __name__ == "__main__":
    build_l7_http_dns()
    build_l6_tls_vs_http()
    build_l5_session()
    build_l4_transport()
    build_l3_network()
    build_l2_datalink()
    print("Generated all synthetic workshop .pcap files successfully.")
