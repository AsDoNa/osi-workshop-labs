# Lab 05 — Session Layer (Cookies & Session State)

## How the Internet Works Here
HTTP is stateless—every request is a stranger to the server. To keep you logged in after you type your password once, the server issues a **session cookie** (or JWT) that your browser automatically attaches to every follow-up request.

*(Reality check: real protocols like TLS and HTTP cookies blur Layers 5 and 6—use this to see where the OSI model is a map, not rigid law.)*

## What's Weak
Once a session cookie is issued, **whoever presents that cookie *is* you**—no password or MFA required. If an Evil Twin sniffs a cookie off unencrypted traffic, they can replay it directly.

## Core Lab (6 min)
1. Open `l5_session_cookie.pcap` and find the `Cookie:` header inside Alice's `GET /account/balance` request.
2. Double-click `session_lab.html` to open it in your browser (works completely offline).
3. Paste Alice's stolen `session_id` into the page (or set it via DevTools Console: `localStorage.setItem('session_id', '...')`) and watch yourself log in as **Alice (Admin)** without ever knowing her password.

## Stretch Lab
* Which cookie flags (`HttpOnly`, `Secure`, `SameSite`) stop JavaScript theft (XSS), cleartext sniffing (Evil Twin), and cross-site forgery (CSRF)?
* Go deeper at home: [PortSwigger Web Security Academy — Authentication & Session Labs](https://portswigger.net/web-security/authentication).

## Progressive Hints
<details><summary>Hint 1 (Concept)</summary>Look at the HTTP request headers in <code>l5_session_cookie.pcap</code>.</details>
<details><summary>Hint 2 (Direction)</summary>Filter <code>http.cookie</code> in Wireshark and copy the value after <code>session_id=</code>.</details>
<details><summary>Hint 3 (Answer Check)</summary>The stolen token is <code>ADMIN_SESSION_7741B</code>.</details>

## Defense
* Set `Secure` (never send over plain HTTP), `HttpOnly` (hide from JavaScript), and `SameSite=Lax/Strict` on all session cookies.
* Short session lifetimes + server-side invalidation on logout.
