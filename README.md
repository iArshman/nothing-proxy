<div align="center">

# NOTHING PROXY

**Transparent Xray-core proxy gateway for Android (Magisk / KernelSU / APatch).**

Route your entire phone—and every device connected to its Wi-Fi hotspot or USB tethering—through Xray-core with zero per-device client setup.

![Version](https://img.shields.io/badge/release-v1.0.0-d71921?style=flat-square)
![Android](https://img.shields.io/badge/Android-6.0%20→%2016-3dd68c?style=flat-square&logo=android&logoColor=white)
![ABI](https://img.shields.io/badge/ABI-arm64--v8a%20%7C%20armeabi--v7a-1c1c1f?style=flat-square)
![Root](https://img.shields.io/badge/Magisk%20%7C%20KernelSU%20%7C%20APatch-supported-f4f4f5?style=flat-square)
![Core](https://img.shields.io/badge/engine-Xray--core-d71921?style=flat-square)

[Releases](https://github.com/iArshman/nothing-proxy/releases) · [Quick Start](#quick-start) · [Features](#features) · [CLI Reference](#command-line-adb--termux)

<br>

<table>
  <tr>
    <td align="center"><b>Home</b><br><img src="docs/screenshots/dashboard-status-dark.png" width="200" alt="Nothing Proxy Home Screen"></td>
    <td align="center"><b>Servers &amp; Benchmark</b><br><img src="docs/screenshots/dashboard-nodes-dark.png" width="200" alt="Nothing Proxy Servers"></td>
    <td align="center"><b>Per-App Split</b><br><img src="docs/screenshots/dashboard-apps-dark.png" width="200" alt="Nothing Proxy App Split"></td>
    <td align="center"><b>Settings</b><br><img src="docs/screenshots/dashboard-settings-dark.png" width="200" alt="Nothing Proxy Settings"></td>
  </tr>
  <tr>
    <td align="center"><b>Subscriptions &amp; Quota</b><br><img src="docs/screenshots/dashboard-clients-dark.png" width="200" alt="Nothing Proxy Subscriptions"></td>
    <td align="center"><b>Transport &amp; Anti-DPI</b><br><img src="docs/screenshots/dashboard-dns-dark.png" width="200" alt="Nothing Proxy Transport & Anti-DPI"></td>
    <td align="center"><b>Geo Routing Rules</b><br><img src="docs/screenshots/dashboard-geo-dark.png" width="200" alt="Nothing Proxy Geo Rules"></td>
    <td align="center"><b>Local Ports &amp; Logs</b><br><img src="docs/screenshots/dashboard-config-dark.png" width="200" alt="Nothing Proxy Ports & Logs"></td>
  </tr>
</table>

</div>

---

## Highlights

- **Whole-Phone + Hotspot & USB Tethering Gateway:** Transparently intercepts local app traffic (`OUTPUT`) and tethered client traffic (`PREROUTING` across `wlan+`, `ap+`, `swlan+`, `rndis+`, `ncm+`) via Linux `xt_TPROXY` (with automatic `nat REDIRECT` fallback on older kernels).
- **Streamlined 4-Tab Web Dashboard:** Built-in mobile-first control panel (`Home`, `Servers`, `Split`, `Settings`) served on port `9090` and integrated with KernelSU / APatch WebUI.
- **Real HTTP 204 URL Delay (`U`) & Download Speed Benchmark (`Mbps`):** Spins up an isolated ephemeral Xray instance per node to measure real end-to-end HTTP 204 round-trip latency and live throughput in `Mbps` without disrupting your active tunnel.
- **Anti-DPI TLS Fragmentation & Multiplexing:** Built-in Xray `fragment` (`tlshello` / `1-3` / `1-5` packet splitting with configurable byte length and interval) plus `Mux.Cool` and `XUDP` multiplexing to bypass deep packet inspection.
- **Rich Subscription Telemetry & Deep Links:** Supports `https://`, `happ://`, and `incy://` (including `happ://crypt3/...` payloads), parses `Subscription-Userinfo` headers for live traffic quota bars and expiry countdowns, decodes provider announcements, and spoofs client identity (`Happ` / `Incy` / `v2rayNG` / `ClashMeta`) with `X-Device-HWID` headers.
- **Honest Connectivity Probe & Net-Switch Watchdog:** Verifies real end-to-end tunnel reachability (`CONNECTED` / `UNTESTED` / `NO INTERNET` / `TUNNEL FAILED`) and automatically re-arms Netfilter rules when switching between Wi-Fi and mobile data.

---

## Quick Start

1. Download the module package for your device from [Releases](https://github.com/iArshman/nothing-proxy/releases):

   | Package | Target Devices |
   | --- | --- |
   | `nothing-proxy-v1.0.0-universal.zip` | Universal package (`arm64-v8a` + `armeabi-v7a`) |
   | `nothing-proxy-v1.0.0-arm64-v8a.zip` | 64-bit ARM Android devices |
   | `nothing-proxy-v1.0.0-armeabi-v7a.zip` | 32-bit ARMv7 Android devices |

   Each package includes a `.sha256` checksum file.

2. Flash the ZIP in **Magisk**, **KernelSU**, or **APatch** (`Modules` → `Install from storage`) and reboot.
3. Open the **Nothing Proxy** control panel:
   - On your phone browser: `http://127.0.0.1:9090`
   - From a tethered laptop/tablet: `http://<phone-lan-ip>:9090`
   - Directly via the **WebUI** button in KernelSU / APatch / MMRL.
4. Import a server or subscription under **Servers** (`+`), select a node, and tap **Connect**.

---

## Features

### 1. Home & Tunnel Telemetry
- **Status & Connectivity Probe:** Displays real-time tunnel state (`STANDBY`, `PROBING...`, `CONNECTED`, `UNTESTED`, `NO INTERNET`, or `TUNNEL FAILED`) with an on-demand **Probe** button that verifies proxied Google 204 and direct GitHub reachability.
- **Live Throughput Sparklines:** Real-time download (`RX`) and upload (`TX`) rates, cumulative session totals, active latency, routing mode, and battery level.

### 2. Servers, Real URL Delay & Speed Benchmark
- **Multi-Protocol Support:** Import `vless://` (`reality`, `xhttp`, `ws`, `grpc`, `tls`), `trojan://`, `vmess://`, `ss://`, `hysteria2://` / `hy2://`, `wireguard://` / `wg://`, WireGuard `.conf`, QR codes, and full Xray outbound JSON.
- **Ping & Speed Sheet:** Run **Real URL Test (HTTP 204)** (`U` badge), **TCP Handshake Ping** (`T` badge), **Auto-Select Fastest**, or **Download Speed Test (`Mbps`)** with configurable test URLs and concurrency (`1`–`12` workers).
- **3-Dot Cleanup Menu:** Sort servers by Default Order, Latency, Download Speed, or Name (A–Z); multi-select batch delete; or remove **Invalid/Unreachable**, **Duplicates**, or **All Servers** with confirmation.

### 3. Per-App Split Tunneling
- **Whole Phone by Default:** Routes all apps through the tunnel out of the box.
- **Enable App Split Master Switch:** Toggle on per-app UID routing and choose **Proxy Only** (whitelist selected apps) or **Skip Proxy** (bypass selected apps) with an instant bottom-sheet app picker.

### 4. Settings & Anti-Leak Controls
- **Routing Mode Sheet:** Switch between **Rule** (smart domestic bypass), **Global** (all traffic via tunnel), and **Direct**.
- **Kill Switch:** Drops non-tunnel outbound traffic in Netfilter if Xray stops or crashes to prevent IP leaks.
- **Transport & Anti-DPI:** Configure TLS ClientHello fragmentation (`tlshello`, `1-3`, `1-5`, length, interval) and Xray `Mux.Cool` + `XUDP`.
- **Local Proxy Ports:** Customize local SOCKS5 (`10808`) and HTTP (`10809`) inbound ports, toggle LAN/hotspot binding (`0.0.0.0`), and enable optional username/password authentication.
- **DNS & Geo Rules:** Configure Remote DoH/TCP and Direct DNS resolvers with separate IPv4/IPv6 query strategies (`UseIPv4`, `UseIPv6`, `UseIP`), DNS port-53 redirect, and one-tap Geo database updates (`Chocolate4U`, `FDeghy`, `Loyalsoldier`).

---

## Command Line (ADB / Termux)

Nothing Proxy installs a system-wide `nothing-proxy` CLI binary:

```bash
su -c nothing-proxy status
su -c nothing-proxy start
su -c nothing-proxy stop
su -c nothing-proxy clients                # list connected Wi-Fi hotspot & USB tethered devices
su -c nothing-proxy reset-config           # restore factory base Xray config.json
su -c nothing-proxy geo-source             # inspect configured & installed geo database source
su -c nothing-proxy update-geo             # update geoip.dat & geosite.dat over direct WAN
su -c nothing-proxy update-geo fdeghy      # switch to FDeghy/Iran-v2ray-rules and update
su -c nothing-proxy update-geo chocolate4u # switch to Chocolate4U/Iran-v2ray-rules and update
su -c nothing-proxy backup /sdcard/nothing-proxy-backup.json
su -c nothing-proxy restore /sdcard/nothing-proxy-backup.json
```

---

## Build from Source

Requires Go 1.23+, `bash`, `curl`, `unzip`, and `zip`:

```bash
chmod +x build.sh
./build.sh                         # builds v1.0.0 (versionCode 100) for universal, arm64-v8a, armeabi-v7a
./build.sh v1.0.0 100              # explicit version and versionCode
```

---

## Author

Designed and maintained by **[iArshman](https://github.com/iArshman)**.
