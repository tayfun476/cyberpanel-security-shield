<p align="right"><strong>Language / Dil:</strong> <strong>🇬🇧 English</strong> · <a href="README.tr.md">🇹🇷 Türkçe</a></p>

# CyberPanel Security Shield v4.1 & Pro Enterprise Suite (Open Source)

![CyberPanel Security Shield v4.1 — AI Bot Blocker & Traffic Reducer](docs/images/cover-v4-ai-bot-shield.jpg)

A **free, open-source, auditable** security and enterprise management suite built for **CyberPanel + OpenLiteSpeed** servers.

This repository includes two core modules:
1. **Security Shield & CPU Guard v4.1** — 3-Layer AI Bot Blocker & Traffic Reducer, Linux Rootkit/Malware Scanner, Live CPU/RAM Guard, and Fail2Ban Integration.
2. **CyberPanel Pro Enterprise Suite v3.5** — Open-source alternative to paid add-ons: WordPress Manager, Backups, Security Scanner, and Server Operations Hub.

> Official project page & technical documentation: **[tayfuntaskin.com.tr/yazilimlar](https://tayfuntaskin.com.tr/yazilimlar)**

---

## Key Features

### 1. 3-Layer AI Bot Blocker & Traffic Reducer (v4.1)
- **Layer 1 — OpenLiteSpeed Edge (`.htaccess`) Blocking:** Blocks 49+ AI scrapers and aggressive SEO bots (`GPTBot`, `ClaudeBot`, `Bytespider`, `CCBot`, `Amazonbot`, `Meta-ExternalAgent`, `AhrefsBot`, `SemrushBot`, etc.) with `HTTP 403` **before PHP or MySQL is ever triggered**, dramatically reducing bandwidth and CPU load.
- **Layer 2 — Fail2Ban `cyberpanel-aibot` Jail:** Automatically bans persistent scraper IPs at the firewall level.
- **Layer 3 — Live Telemetry Dashboard (`/firewall/securityShield`):** Real-time blocked bot breakdown, estimated bandwidth saved, and one-click rule updates.
- **Search Engine & User Whitelist:** `Googlebot`, `Bingbot`, `WhatsApp`, `YandexBot`, and real browsers (`HTTP 200`) are completely unaffected.

![AI Bot Blocker v4.1 UI](docs/images/ui-ai-bot-blocker-v4.jpg)

### 1B. Layer 4 — E-Commerce Faceted Search & Spoofed Botnet L7 Flood Shield (NEW in v4.1.0)
- **Referer-less Filter Flood Blocking:** Automatically drops rotating proxy botnets hammering combinatorial e-commerce filter URLs (`?q=`, `?order=`, `?orderby=`, `?filter_`, `?min_price=`, `?max_price=`, `?resultsPerPage=`) on PrestaShop, WooCommerce, and OpenCart with `HTTP 403` at the OpenLiteSpeed edge (0ms PHP, 0 MySQL).
- **Obsolete Spoofed Browser Blocker:** Blocks botnets spoofing ancient `Chrome/50–99` and `Firefox/40–89` User-Agents on dynamic pages while keeping real modern browsers and search engines 100% unaffected.

### 2. Security Shield & CPU Guard
- Deep Linux rootkit & hidden process scanner (gsocket, `/proc` bind mounts, suspicious binaries)
- Automated high-CPU / high-RAM runaway process guard

![Security Shield UI](docs/images/ui-security-shield.jpg)

### 3. Pro Enterprise Suite v3.5
- Free open-source alternative to CyberPanel paid add-ons (WordPress bulk operations, backups, server tuning)

![Pro Enterprise Suite UI](docs/images/ui-pro-enterprise-suite.jpg)

---

## One-Line Auto Installer (Ubuntu / AlmaLinux + CyberPanel)

```bash
curl -fsSL https://tayfuntaskin.com.tr/assets/downloads/cyberpanel-security-shield/install.txt | sudo bash
```

Or clone and install locally:

```bash
git clone https://github.com/tayfun476/cyberpanel-security-shield.git
cd cyberpanel-security-shield
sudo bash install.sh
```

---

## Developer & License

- **Developer:** [Tayfun Taşkın](https://tayfuntaskin.com.tr)
- **License:** [MIT License](LICENSE)