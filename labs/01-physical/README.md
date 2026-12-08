# Lab 01 — Physical Layer (Radio Waves, RSSI & Hardware Trust)

## How the Internet Works Here
At the very bottom, there are no passwords, IPs, or frames—just **physics**: radio waves (Wi-Fi), electrical voltage (Ethernet), or pulses of light (fibre-optic cable).

## What's Weak
Radio broadcasts to everyone in range, and phones/laptops automatically prefer the **strongest signal (RSSI)**—so an Evil Twin sitting closer or transmitting louder wins the automatic reconnect right after a Layer 2 deauth. Physical ports also trust whatever plugs in (hardware taps, **BadUSB**).

## Core Lab (5 min)
1. Open `wifi_scan_capture.txt` (captured in the workshop room) and hunt the Evil Twin:
   * Which **BSSID** is the Evil Twin impersonating `Workshop_Guest_WiFi`?
   * List **three giveaways** in the scan output (signal strength/RSSI, encryption, and vendor OUI).
2. **Optional live scan** on your own device to see real BSSIDs and signal strengths in the room:
   * **Windows:** `netsh wlan show networks mode=bssid`
   * **Linux:** `nmcli dev wifi list`
   * **macOS:** Hold `Option` and click the Wi-Fi icon in the menu bar to view BSSID, Channel, and RSSI.

## Stretch Lab
* Can software encryption at Layer 6 stop a Layer 1 **RF Jammer**? Think about the CIA triad (**Confidentiality** vs. **Availability**).

## Progressive Hints
<details><summary>Hint 1 (Concept)</summary>RSSI is measured in negative dBm—closer to <code>0</code> means a much stronger signal (e.g., <code>-31 dBm</code> is far louder than <code>-68 dBm</code>).</details>
<details><summary>Hint 2 (Direction)</summary>Look for two rows sharing the exact same SSID (<code>Workshop_Guest_WiFi</code>) and compare every column.</details>
<details><summary>Hint 3 (Answer Check)</summary>Evil Twin is <code>de:ad:be:ef:00:99</code>: much stronger signal (<code>-31 dBm</code> vs <code>-68 dBm</code>), downgraded to <code>OPEN (None)</code> instead of <code>WPA2-PSK</code>, and generic USB adapter OUI instead of Cisco.</details>

## Defense
* **Physical security** (locked wiring closets, port security / **802.1X**).
* **End-to-end encryption above L1** (TLS + VPN) so sniffing the medium yields nothing useful.
