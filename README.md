# OneGuard — Network Security Suite for OnePlus 11 (ColorOS)

Native Android (Kotlin + Jetpack Compose, non-root) network security app tailored for the **OnePlus 11 running ColorOS**.

## Features
- **Shield Dashboard**: Live security score gauge, one-tap local VPN toggle, mode selector (`DNS Shield` / `App Firewall`), live counters, and a **ColorOS Keep-Alive** battery optimization helper.
- **Local VPN Engine & Encrypted DoH**:
  - **DNS Shield mode**: Intercepts only the virtual DNS IP (`10.111.222.2/32`) so regular HTTPS/gaming traffic stays native; blocks malware/ads/trackers/telemetry locally (`0.0.0.0`/`NXDOMAIN`) and forwards allowed queries over direct-IP **RFC 8484 DNS-over-HTTPS** with `protect()`ed sockets and UDP fallback.
  - **App Firewall mode**: Blackholes selected blocked apps and extracts **TLS ClientHello SNI hostnames** in the live traffic log.
- **Wi-Fi Auditor**: Encryption check (WPA3/WPA2/WEP/Open), Wi-Fi standard/band/speed, **Evil Twin / rogue AP detection** via saved BSSID & security fingerprints, **DNS hijack probe** (System DNS vs. Cloudflare DoH), HTTP proxy & ColorOS Private DNS checks, gateway RTT/jitter, and nearby AP scanner.
- **LAN & Port Scanner**: Concurrent subnet discovery (ICMP + TCP probes + UPnP/SSDP multicast), newly seen `UNKNOWN` device alerts with trust/rename controls, and a 24-port TCP risk scanner with banners and remediation tips.
- **Firewall, DNS Blocker & Traffic Monitor**: Per-app blocking (user/system/blocked filters), upstream resolver picker (Cloudflare Security, Quad9, AdGuard, Cloudflare, Google), optional StevenBlack community hosts sync, custom allow/block rules, and live traffic log with CSV share export.
- **Diagnostics Toolkit**: SSL/TLS certificate inspector (`A+`–`F` grade), live ICMP/TCP ping & jitter sparkline, multi-resolver DNS compare, public IP/ISP/ASN & DNS leak check, and HTTP security header auditor.

## Download & Install
1. Open the **Releases** page of this repository on your OnePlus 11 and download `OneGuard-v1.0.0-debug.apk`.
2. Tap the APK to install (enable *Install unknown apps* for your browser/file manager if prompted).
3. Inside **OneGuard**, tap **Allow Unrestricted** on the Dashboard's ColorOS card (or *Settings → Apps → App management → OneGuard → Battery usage → Allow background activity*), and optionally lock OneGuard in Recents so ColorOS doesn't kill the VPN service.
4. Grant **Location** on the **Wi-Fi** tab to enable SSID, BSSID, and Evil Twin nearby-AP scanning.

## Build from Source
Requires JDK 17+, Android SDK (`compileSdk 35`, `build-tools 35.0.0`), and Gradle 8.8+.

```bash
gradle testDebugUnitTest assembleDebug
```
The compiled APK is output to `app/build/outputs/apk/debug/app-debug.apk`.
