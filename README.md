# OneGuard — Network Security Suite for OnePlus 11 (ColorOS)

Native Android (Kotlin + Jetpack Compose, non-root) network security & diagnostics app tailored for the **OnePlus 11 running ColorOS**.

## What's New in v1.1.0
- **Autonomous Multi-Feed AdBlock Engine**: Merges **AdAway + StevenBlack + HaGeZi Multi-Light** (auto-synced every 24h), adds ColorOS/HeyTap & India mobile ad/telemetry domains, **Aggressive Heuristic** subdomain blocking with a safe banking/UPI allowlist, **HTTPS/SVCB anti-bypass** blocking, and a live domain rule tester.
- **IPv6 DNS Shield Routing**: Intercepts and filters both IPv4 (`10.111.222.2`) and IPv6 (`fd00:111:222::2`) DNS queries so dual-stack Wi-Fi and 5G networks cannot bypass OneGuard.
- **Wi-Fi Channel Spectrum Inspector**: Live 2.4 GHz / 5 GHz bell-curve channel graph showing nearby APs, overlap, rogue AP highlights, and least-crowded channel recommendations.
- **High-Throughput Multi-Stream Speed Test & Downloader**: Parallel **1–8 HTTPS stream** speed tester (aggregate Mbps, peak Mbps, latency, per-stream bars) plus an HTTP `Range` parallel file downloader with single-stream fallback.
- **Cellular Signal Monitor & Optimizer**: Real 5G NR / 4G LTE signal strength (`dBm`, bars, `RSRQ`, `SINR`, `EARFCN`/`NR-ARFCN`) plus ColorOS shortcuts (*5G/4G Network Mode*, *Airplane Mode Reset*, *Wi-Fi Calling*). *(Note: Android/ColorOS modem firmware locks physical RF transmit power, so no app can directly boost or lower radio TX power.)*
- **Residential Exit / Proxy Tester**: Verifies whether your current exit IP or your own **self-hosted/custom SOCKS5 or HTTP residential proxy** belongs to a residential ISP vs. datacenter ASN. *(OneGuard never bundles hidden or untrusted free proxies.)*
- **ColorOS Quick Settings Tile & Real-Time Alerts**: 1-tap notification-shade toggle (`GuardTileService`), deduplicated notifications for Evil Twin / DNS hijack / weak Wi-Fi / unknown LAN devices, and automatic Wi-Fi re-audit on network switch.
- **UI Polish, Themes, History & Backup**: Live **AMOLED Dark / Frost Light** toggle, allowed-vs-blocked ratio bar, top-blocked domains chart, persistent cumulative counters, saved Wi-Fi/LAN scan history, **Traceroute**, **RDAP/WHOIS lookup**, and JSON **Backup & Restore** of rules/apps.
- **Smaller Release APK**: R8 code & resource shrinking enabled (`versionCode 2`, `v1.1.0`).

## Download & Install
1. Open the **[Releases](https://github.com/Donaldjani/OneGuard/releases)** page on your OnePlus 11 and download `OneGuard-v1.1.0-release.apk` (recommended — smaller & faster).
2. Tap the APK to install *(enable **Install unknown apps** when prompted)*. If upgrading from a build signed with a different key, uninstall the previous version first.
3. Inside **OneGuard**, tap **Allow Unrestricted** on the ColorOS card, lock OneGuard in Recents, and optionally add the **OneGuard** tile to your ColorOS Quick Settings shade.
4. Grant **Location** on the **Wi-Fi** tab for SSID/BSSID, Evil Twin, channel spectrum, and cellular tower EARFCN/NR-ARFCN inspection.

## Build from Source
```bash
gradle testDebugUnitTest assembleRelease assembleDebug --no-daemon
```
