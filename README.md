<p align="right"><strong>Language / Dil:</strong> <strong>🇬🇧 English</strong> · <a href="README.tr.md">🇹🇷 Türkçe</a></p>

# CyberPanel Security Shield v4.2 & Pro Enterprise Suite (Open Source)

![CyberPanel Security Shield v4.2 — Live SOC Monitor & AI Bot Blocker](docs/images/ui-soc-world-map-v420.jpg)

A **free, open-source, auditable** security, real-time SOC monitoring, and enterprise management suite built for **CyberPanel + OpenLiteSpeed** servers.

This repository includes two core modules:
1. **Security Shield & CPU Guard v4.2** — On-Demand 3-Mode Live Attack & Traffic SOC Monitor, 4-Layer AI Bot & E-Commerce L7 Flood Shield, Linux Rootkit/Malware Scanner, Live CPU/RAM Guard, and Fail2Ban Integration.
2. **CyberPanel Pro Enterprise Suite v3.5** — Open-source alternative to paid add-ons: WordPress Manager, Backups, Security Scanner, and Server Operations Hub.

> Official project page & technical documentation: **[tayfuntaskin.com.tr/yazilimlar](https://tayfuntaskin.com.tr/yazilimlar)**

---

## What's New in v4.2.0 — On-Demand Live Attack & Traffic SOC Monitor

Monitor attacks and live HTTP traffic across all CyberPanel domains directly from `/firewall/securityShield` with **zero idle CPU overhead** — polling only runs while the SOC overlay is open and stops immediately when closed (`ESC`).

### 3 Selectable SOC Display Modes
- **🌍 World Attack Map Mode (`map`):** Zero-CDN HTML5 Canvas dark vector world map with animated parabolic arcs (`HTTP 403` blocked in red, `HTTP 200` allowed in green), live server target radar, **Top Attacking Countries**, and **Top Attacker IPs** with one-click Fail2Ban banning.
- **💻 Command-Line CLI Terminal Mode (`cli`):** Authentic dark Linux `tail -f` access log terminal with syntax-highlighted status codes, automatic threat classification (`AI_BOT`, `FACETED_FLOOD`, `SPOOFED_BOTNET`, `NOT_FOUND`, `NORMAL`), domain & threat filters, Pause/Resume, Clear, and inline **`[BAN]`** buttons.
- **📊 Hybrid Split-Screen SOC Mode (`hybrid`):** Live World Attack Map on top paired with synchronized CLI terminal stream below.

![CyberPanel Security Shield v4.2 — CLI Live Terminal Mode](docs/images/ui-soc-cli-terminal-v420.jpg)

---

## Core Security Layers

### 1. 3-Layer AI Bot Blocker & Traffic Reducer (v4.0+)
- **Layer 1 — OpenLiteSpeed Edge (`.htaccess`) Blocking:** Blocks 49+ AI scrapers and aggressive SEO bots (`GPTBot`, `ClaudeBot`, `Bytespider`, `CCBot`, `Amazonbot`, `Meta-ExternalAgent`, `AhrefsBot`, `SemrushBot`, etc.) with `HTTP 403` **before PHP or MySQL is ever triggered**, dramatically reducing bandwidth and CPU load.
- **Layer 2 — Fail2Ban `cyberpanel-aibot` Jail:** Automatically bans persistent scraper IPs at the firewall level.
- **Layer 3 — Live Telemetry Dashboard (`/firewall/securityShield`):** Real-time blocked bot breakdown, estimated bandwidth saved, and one-click rule updates.
- **Search Engine & User Whitelist:** `Googlebot`, `Bingbot`, `WhatsApp`, `YandexBot`, and real browsers (`HTTP 200`) remain 100% unaffected.

![AI Bot Blocker UI](docs/images/ui-ai-bot-blocker-v4.jpg)

### 2. Layer 4 — E-Commerce Faceted Search & Spoofed Botnet L7 Flood Shield (v4.1+)
- **Referer-less Filter Flood Blocking:** Automatically drops rotating proxy botnets hammering combinatorial e-commerce filter URLs (`?q=`, `?order=`, `?orderby=`, `?filter_`, `?min_price=`, `?max_price=`, `?resultsPerPage=`) on PrestaShop, WooCommerce, and OpenCart with `HTTP 403` at the OpenLiteSpeed edge (`0ms` PHP, `0` MySQL queries).
- **Obsolete Spoofed Browser Blocker:** Blocks botnets spoofing ancient `Chrome/50–99` and `Firefox/40–89` User-Agents on dynamic pages while keeping real modern browsers unaffected.

### 3. Security Shield & CPU Guard
- Deep Linux rootkit & hidden process scanner (gsocket, `/proc` bind mounts, suspicious binaries)
- Automated high-CPU / high-RAM runaway process guard

![Security Shield UI](docs/images/ui-security-shield.jpg)

### 4. Pro Enterprise Suite v3.5
- Free open-source alternative to CyberPanel paid add-ons (WordPress bulk operations, backups, server tuning)

![Pro Enterprise Suite UI](docs/images/ui-pro-enterprise-suite.jpg)

---

## One-Line Auto Installer & Upgrade (Ubuntu / AlmaLinux + CyberPanel)

Run the same command to install cleanly or upgrade an existing installation to **v4.2.0**:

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
- **License:** [MIT License](LICENSE) — Free to use and share provided the **Tayfun Taşkın** developer attribution/signature is preserved.