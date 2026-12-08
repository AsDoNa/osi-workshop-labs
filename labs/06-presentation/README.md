# Lab 06 — Presentation Layer (Encoding & TLS Encryption)

## How the Internet Works Here
Layer 6 translates data so both ends agree on its format—text encoding (UTF-8), compression, and **TLS encryption** so nobody sitting on the wire can read your password.

## What's Weak
Encryption only protects you if both sides *use* it and verify certificates. An **Evil Twin** can perform **SSL Stripping**—downgrading a non-HSTS site from HTTPS to plain HTTP so your password travels in cleartext. Encoding itself can also be abused via **Unicode lookalike (homograph) domains**.

## Core Lab (6 min)
1. Open `l6_tls_vs_http.pcap` in Wireshark (or a browser pcap viewer):
   * Filter `http` and read the **SSL-stripped password** sent over port 80.
   * Filter `tls` on the second connection (port 443). Try reading the Application Data packet—it's encrypted ciphertext. Now expand the **TLS ClientHello** packet: what domain name is *still* visible in cleartext (SNI)?
2. Open `lookalike_domains.txt` and run:
   ```bash
   python3 -c "for l in open('lookalike_domains.txt'): l=l.strip(); print(l, [hex(ord(c)) for c in l]) if l.startswith('http') else None"
   ```
   Spot the non-ASCII Cyrillic character (`0x430`) masquerading as the letter `a` (`0x61`).

## Stretch Lab
* Run `curl -I https://google.com` and look for the `strict-transport-security` (**HSTS**) header. Why does HSTS defeat SSL stripping?
* Go deeper at home: [SEED Labs — TLS / PKI Lab](https://seedsecuritylabs.org/Labs_20.04/Crypto/Crypto_TLS/).

## Progressive Hints
<details><summary>Hint 1 (Concept)</summary>Compare port 80 (HTTP) vs. port 443 (TLS) in <code>l6_tls_vs_http.pcap</code>.</details>
<details><summary>Hint 2 (Direction)</summary>Use filter <code>tls.handshake.extensions_server_name</code> to jump straight to the SNI field.</details>
<details><summary>Hint 3 (Answer Check)</summary>Cleartext password: <code>SSL_Stripped_Password42</code>. Visible TLS SNI: <code>secure.bank.example</code>.</details>

## Defense
* **HSTS + HSTS Preloading** (forces browsers to refuse plain HTTP).
* **Encrypted ClientHello (ECH)** to hide SNI; **Punycode** display in browsers to expose homograph domains.
