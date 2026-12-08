# Lab 07 — Application Layer (DNS & HTTP)

## How the Internet Works Here
Layer 7 is the only layer users directly interact with. When you type `login.workshop.lab` and submit your password:
1. **DNS** acts as the internet's phonebook, turning the domain name into an IP address.
2. **HTTP** formats your login into a structured `POST /login` request with headers and a body.

## What's Weak
Browsers trust the DNS answer they receive, users trust pages that *look* familiar, and web apps often trust raw user input. On an **Evil Twin**, the attacker can spoof DNS so `login.workshop.lab` resolves to *their* IP address and capture your `POST` directly.

## Core Lab (6 min)
Open `l7_http_dns.pcap` in Wireshark (or a browser pcap viewer like [PacketSafari](https://www.packetsafari.com/)):
1. Find the **DNS query** for `login.workshop.lab` and note what IP address the spoofed DNS response returned.
2. Find the **HTTP `POST /login`** packet and recover Alice's username and password.
3. Look at the HTTP `200 OK` response: what header did the server send back to keep Alice logged in?

## Stretch Lab
* Open your browser's **DevTools → Network** tab on any login page and inspect the `POST` request headers and payload.
* Try a real browser-hosted Layer 7 lab: [PortSwigger Web Security Academy — SQL Injection (Apprentice)](https://portswigger.net/web-security/sql-injection/lab-login-bypass).

## Progressive Hints
<details><summary>Hint 1 (Concept)</summary>Look at two protocols in the capture: <code>dns</code> for the address lookup, and <code>http</code> for the login form submission.</details>
<details><summary>Hint 2 (Direction)</summary>Filter by <code>dns</code> to see the resolved IP, then filter by <code>http.request.method == "POST"</code> and expand the HTML Form / Line-based text data.</details>
<details><summary>Hint 3 (Answer Check)</summary>DNS resolved to Evil Twin IP <code>192.168.50.66</code>; password is <code>Summer2026!Coffee</code>; server set cookie <code>session_id=ws_alice_9f83c2a1</code>.</details>

## Defense
* **DNSSEC / DNS-over-HTTPS (DoH)** to stop DNS spoofing.
* **Parameterized queries** to stop SQL injection; **FIDO2/Passkeys** to resist phishing.
