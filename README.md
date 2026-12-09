<div align="center">

# Noryx

**Transparent Xray proxy gateway for Android, with an app-style web dashboard.**

Route your whole phone, and every device on its hotspot, through Xray-core. Runs as a Magisk / KernelSU / APatch module on Android 6 – 16.

![Android](https://img.shields.io/badge/Android-6.0%20→%2016-3ddc84?logo=android&logoColor=white)
![ABI](https://img.shields.io/badge/ABI-arm64--v8a%20%7C%20armeabi--v7a-blue)
![Root](https://img.shields.io/badge/Magisk%20%7C%20KernelSU%20%7C%20APatch-supported-orange)
![Core](https://img.shields.io/badge/core-Xray--core-8a2be2)

[English](README.md) · [فارسی](README_FA.md) · [Releases](https://github.com/iArshman/noryx/releases)

<br>

<table>
  <tr>
    <td align="center"><img src="docs/screenshots/dashboard-status-dark.png" width="190" alt="Noryx home screen, dark theme"></td>
    <td align="center"><img src="docs/screenshots/dashboard-nodes-dark.png" width="190" alt="Noryx saved nodes"></td>
    <td align="center"><img src="docs/screenshots/dashboard-clients-dark.png" width="190" alt="Noryx tethered clients"></td>
    <td align="center"><img src="docs/screenshots/dashboard-status-light.png" width="190" alt="Noryx home screen, light theme"></td>
  </tr>
</table>

</div>

---

## Why Noryx

- **One switch for everything.** Local apps *and* Wi-Fi hotspot / USB-tethered devices go through the proxy, with no per-device setup.
- **Looks and feels like an app.** A mobile-first dashboard with a bottom navigation bar, dark and light themes, live speed and resource stats, and one-tap **Connect / Disconnect**.
- **Fast node management.** Import links, WireGuard configs and Xray JSON, keep several subscriptions, ping everything, and jump to the **Fastest** node.
- **Smart routing.** Rule / Global / Direct modes, Iran and China bypass, ad blocking, custom lists and per-app split tunneling.
- **Upgrade-safe.** Nodes, subscriptions, DNS, geo rules and app rules survive module updates.

## Screenshots

> Demo data: example servers and sample values, rendered from the real Noryx web dashboard.

<table>
  <tr>
    <td align="center" valign="top"><b>Home</b><br><img src="docs/screenshots/dashboard-status-dark.png" width="200" alt="Home"></td>
    <td align="center" valign="top"><b>Nodes &amp; subscriptions</b><br><img src="docs/screenshots/dashboard-nodes-dark.png" width="200" alt="Nodes"></td>
    <td align="center" valign="top"><b>Tethered clients</b><br><img src="docs/screenshots/dashboard-clients-dark.png" width="200" alt="Clients"></td>
    <td align="center" valign="top"><b>Per-app split tunneling</b><br><img src="docs/screenshots/dashboard-apps-dark.png" width="200" alt="Apps"></td>
    <td align="center" valign="top"><b>DNS</b><br><img src="docs/screenshots/dashboard-dns-dark.png" width="200" alt="DNS"></td>
  </tr>
  <tr>
    <td align="center" valign="top"><b>Geo rules</b><br><img src="docs/screenshots/dashboard-geo-dark.png" width="200" alt="Geo rules"></td>
    <td align="center" valign="top"><b>Backup &amp; config</b><br><img src="docs/screenshots/dashboard-config-dark.png" width="200" alt="Config"></td>
    <td align="center" valign="top"><b>Runtime logs</b><br><img src="docs/screenshots/dashboard-logs-dark.png" width="200" alt="Logs"></td>
    <td align="center" valign="top"><b>Home (light)</b><br><img src="docs/screenshots/dashboard-status-light.png" width="200" alt="Home, light theme"></td>
    <td align="center" valign="top"><b>Nodes (light)</b><br><img src="docs/screenshots/dashboard-nodes-light.png" width="200" alt="Nodes, light theme"></td>
  </tr>
</table>

## Quick start

1. Download the ZIP for your device from the [latest release](https://github.com/iArshman/noryx/releases):

   | File | Use it for |
   | --- | --- |
   | `noryx-<version>-universal.zip` | Any supported device (contains both ABIs) |
   | `noryx-<version>-arm64-v8a.zip` | 64-bit ARM phones (smaller download) |
   | `noryx-<version>-armeabi-v7a.zip` | 32-bit ARM phones / Android 6 |

   Each file has a matching `.sha256` checksum.

2. Flash it in **Magisk**, **KernelSU** or **APatch** (Modules → Install from storage) and reboot.
3. Open the dashboard:
   - on the phone: `http://127.0.0.1:9090`
   - from a PC or tablet on the same Wi-Fi / hotspot: `http://<phone-ip>:9090`
   - on KernelSU you can also open it from the module's **WebUI** button.
4. Add a node or a subscription on the **Nodes** tab, then tap **Connect**.

The module starts automatically on boot. The module's **Action** button starts it if it was stopped.

## Features

- **System-wide and hotspot / NAT transparent proxy.** Captures local apps (`OUTPUT`) and Wi-Fi hotspot / USB tethering clients (`PREROUTING`) on `wlan0`, `ap0`, `swlan0`, `rndis0` and more. Handles `rp_filter`, `route_localnet`, tethering NAT masquerading and forward-chain rules so connected devices keep internet access.
- **Wide Android support.** Detects `xt_TPROXY` at startup and falls back to `nat REDIRECT` on older Android 6 vendor kernels. Memory-tuned for low-RAM devices.
- **Android 12+ tethering offload bypass and netd watchdog.** Disables hardware tether offload so hotspot traffic passes through Netfilter, and restores routing rules and sysctls if Android resets them.
- **Zero-loss upgrades.** `config.json` and `state.json` (nodes, subscriptions, active node, DNS, per-app UIDs) are kept in persistent storage (`/data/adb/passwall/`) across Magisk / KernelSU updates. One-tap **Reset to Default** is available when you need a clean base config.
- **Domain-aware routing and leak prevention.** DNS interception on port 53 plus TLS / HTTP / QUIC sniffing. Rejects Android Private DNS (DoT, port 853), blocks IPv6 leaks and QUIC (UDP 443) so SNI sniffing works.
- **Embedded web dashboard** at `http://127.0.0.1:9090`:
  - Routing modes: `Rule`, `Global`, `Direct`, plus a switch for proxying the local device.
  - **Home:** live download / upload speed, session totals, battery, daemon and Xray CPU / RAM, and a **Check** button for Google (proxied) and GitHub (direct) latency.
  - **Nodes:** import `vless://` (`reality`, `ws`, `xhttp`, `grpc`, `tls`), `trojan://`, `vmess://`, `ss://`, `hysteria2://` / `hy2://`, `wireguard://` / `wg://`, WireGuard `.conf` and Xray JSON. Edit nodes in place, **Ping**, **Ping All**, **Fastest**.
  - **Multiple subscriptions:** plain, Base64, WireGuard and JSON feeds with per-feed enable toggle, auto-update (6 / 12 / 24 h), optional TLS-error bypass, direct-WAN fetching, and active-node preservation on update.
  - **Clients:** live list of hotspot and USB-tethered devices with IP, MAC, hostname, interface and state.
  - **Apps:** per-app UID split tunneling (`Bypass Selected` or `Proxy Only Selected`); hotspot clients stay proxied.
  - **DNS:** remote / direct resolvers with presets and a query strategy (`UseIPv4`, `UseIP`, `UseIPv6`).
  - **Geo rules:** Iran / China bypass, ad blocking, custom direct / proxy / block lists, geo database presets (Chocolate4U, FDeghy, Loyalsoldier) and live updates.
  - **Config:** backup and restore, base Xray `config.json` editor, factory reset.
  - **Logs:** live Xray and daemon output, download and clear.
- **Battery friendly.** 30 s watchdog, sysctl write de-duplication, in-memory state caching, Go GC tuning and page-visibility-aware polling.

## Dashboard guide

<details>
<summary><b>Open the full guide</b></summary>

### Home
- **Status:** `SECURE CONNECTION` when Xray and the Netfilter rules are both active. The footer shows the Xray version, interception mode (`TPROXY (mangle)` or `REDIRECT (nat)`) and the PID.
- **Connect / Disconnect** starts or stops Xray and the Netfilter chains. Use the refresh button in the header to reload.
- **Routing:**
  - **Rule:** domestic traffic goes direct; blocked or foreign traffic goes through the active node.
  - **Global:** everything except private LAN ranges goes through the active node.
  - **Direct:** rules stay installed but all traffic goes direct.
- **Proxy local device:** when on (default), phone apps and tethered clients are proxied. When off, only hotspot / USB clients are proxied, which suits using the phone as a dedicated gateway.

### Nodes
1. **Subscriptions:** enter a name and URL, pick an auto-update interval, optionally ignore TLS errors, then **Add & Fetch** (or **Save**). Feeds are fetched over the direct WAN, and their hostnames are bypassed by Xray's routing rules. Each feed can be updated, edited, disabled or deleted, and **Update All** refreshes every enabled feed. Updating never jumps your selection back to the first node.
2. **Manual import:** paste a share link, WireGuard `.conf` or Xray JSON, then **Import & Connect**. WireGuard runs in userspace (`noKernelTun`) for Android compatibility.
3. **Saved nodes:** **Ping** one node, **Ping All**, **Fastest** to auto-select the lowest latency, **Use** to activate, **Edit** to change alias, host, port or SNI, or paste a new URI.

### Clients
Shows devices on your Wi-Fi hotspot and USB tethering: totals per type, active tether interfaces, and a filter (**All / Hotspot / USB**) with search by hostname, IP, MAC or interface. Discovery combines `/proc/net/arp`, `ip neigh`, DHCP leases (including the Android 11+ tethering APEX location), `iw dev` and `hostapd_cli` where available.

### Apps
- **Bypass Selected Apps:** proxy everything except the ticked apps (banking, local streaming).
- **Proxy Only Selected Apps:** send only the ticked apps through the proxy.
- Tap **Save & Apply App Rules**. Hotspot and USB clients are always proxied.

### DNS
Noryx runs an internal DNS interception server on port `1053` (TCP and UDP).
- **Remote DNS** (blocked and foreign domains, through the tunnel): `tcp://1.1.1.1`, `1.1.1.1`, `tcp://8.8.8.8`, Cloudflare DoH, Google DoH.
- **Direct DNS** (domestic domains, node and subscription hostnames): `1.1.1.1`, `localhost`, `10.202.10.202` (Shecan), `77.88.8.8` (Yandex), `223.5.5.5` (AliDNS).
- **Query strategy:** `UseIPv4` (recommended), `UseIP`, `UseIPv6`.
- **DNS Redirect** hijacks port-53 requests from the phone and tethered devices and blocks DoT on port 853.

### Geo rules
- **Built-in policies:** bypass Iran traffic (`domain:ir`, `geosite:ir`, `geoip:ir`), bypass China traffic (`geosite:cn`, `geoip:cn`), block ads (`geosite:category-ads-all`).
- **Custom lists** (one entry per line): domains, `domain:` tags, `geosite:` tags, IPs, CIDRs and `geoip:` tags, for direct, forced-proxy and blocked traffic.
- **Geo databases:** see size, provider and last update for `geoip.dat` and `geosite.dat`; switch between **Iran (Chocolate4U)**, **Iran (FDeghy)** and **Global (Loyalsoldier)** presets or custom URLs; update over the direct WAN without dropping your session.

### Config & Logs
- **Backup & Restore** exports and imports nodes, subscriptions, DNS, geo, split-tunnel rules and the base config as one JSON file.
- **Base Xray config** can be edited in place (**Save & Apply** validates the JSON and restarts Xray). **Reset to Default** restores the factory config but keeps nodes and subscriptions.
- **Logs** show live Xray and daemon output, with **Download** and **Clear**.

</details>

## Command line (ADB / Termux)

The module installs a `passwall` command (the internal binary name is kept for compatibility):

```bash
su -c passwall status
su -c passwall start
su -c passwall stop
su -c passwall clients                # connected hotspot / USB clients
su -c passwall reset-config           # restore the base Xray config
su -c passwall geo-source             # show configured and installed geo source
su -c passwall update-geo             # update geoip.dat / geosite.dat
su -c passwall update-geo fdeghy      # switch to FDeghy/Iran-v2ray-rules and update
su -c passwall update-geo chocolate4u # switch to Chocolate4U/Iran-v2ray-rules and update
```

## Build from source

Requires Go 1.23, `bash`, `curl`, `unzip` and `zip`.

```bash
chmod +x build.sh

./build.sh                         # uses module.prop version, auto versionCode
./build.sh v1.3.0 130              # custom version and versionCode
MOD_VERSION=v1.3.0 MOD_VERSION_CODE=130 GEO_SOURCE=fdeghy ./build.sh
```

`build.sh` arguments: `[version] [versionCode] [xray-version] [target] [geo-source]`. Targets are `all` (default), `universal`, `arm64-v8a` and `armeabi-v7a`. Geo sources are `chocolate4u` (default), `fdeghy` and `loyalsoldier`.

### Releases

Push a version tag and GitHub Actions builds and publishes the release:

```bash
git tag v1.2.9 && git push origin v1.2.9
```

The workflow derives `version` and `versionCode` from the tag, downloads the latest `XTLS/Xray-core` and the chosen geo rules, builds universal, ARM64 and ARMv7 ZIPs with SHA-256 checksums, and creates the GitHub Release. You can also run it manually from **Actions → Build & Release Noryx → Run workflow**, with optional Xray version, module version, versionCode and geo source.

> Keep the tag in step with `module/module.prop`, since Magisk and KernelSU compare `versionCode` to decide whether a ZIP is an update.

## About

Noryx is maintained by **[iArshman](https://github.com/iArshman)**.

It is a redesigned fork of [Incognito-Coder/passwall-android](https://github.com/Incognito-Coder/passwall-android). The Go proxy engine on top of Xray-core is the original author's work. Noryx adds the app-style web dashboard, KernelSU WebUI support and the release pipeline. The internal module id stays `passwall-android` so upgrades keep your existing nodes and settings.

The idea is inspired by OpenWrt's Passwall, but the code is independent: it was written from scratch in Go for Android, Magisk and KernelSU.
