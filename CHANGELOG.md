# Changelog

## [v4.2.1] - 2026-12-12
### Improved
- **Real Natural Earth World Map (280 Country Polygons, Zero-CDN):** Upgraded the SOC World Map Canvas from low-poly continent blobs to full Natural Earth 110m country borders rendered onto an offscreen-cached 60 FPS canvas with glowing red/green parabolic arcs and a multi-ring emerald radar target.
- **Enterprise SOC Layout:** Upgraded to the 4-card KPI strip (`403 BLOCKED`, `200 ALLOWED`, `LOAD AVG`, `ACTIVE LSPHP`), right sidebar cards with country flags & progress bars, and fixed duplicate template overlay injection.


## [v4.2.0] - 2026-12-12
### Added
- **On-Demand Live Attack & Traffic SOC Monitor (3 Display Modes):** Launch a fullscreen real-time Security Operations Center directly inside `/firewall/securityShield` with **zero idle CPU overhead** (polling runs only while the overlay is open and stops immediately on close / `ESC`).
  - **World Attack Map Mode (`map`):** Zero-CDN HTML5 Canvas dark vector world map with animated parabolic attack arcs (`HTTP 403` red / `HTTP 200` green), live server radar pulse, Top Attacking Countries, and Top Attacker IPs with one-click Fail2Ban banning.
  - **Command-Line CLI Terminal Mode (`cli`):** Authentic dark Linux `tail -f` access log stream with syntax-highlighted HTTP status codes, threat classification badges (`AI_BOT`, `FACETED_FLOOD`, `SPOOFED_BOTNET`, `NOT_FOUND`, `NORMAL`), domain & threat filters, Pause/Resume, Clear, and inline `[BAN]` action.
  - **Hybrid Split-Screen SOC Mode (`hybrid`):** Real-time World Attack Map on top paired with synchronized live CLI log stream underneath.
- **New Backend API Endpoints (`security_guard.py` v4.2.0):**
  - `live_traffic_feed`: Fast 64KB tail parser across all CyberPanel domain access logs with threat classification and 24-hour cached batch GeoIP resolution (`~0.18s` cached).
  - `soc_ban_ip`: Instant IP banning via Fail2Ban `cyberpanel-aibot` jail directly from the SOC monitor.

## [v4.1.0] - 2026-12-11
### Added
- **Layer 4A — E-Commerce Faceted Search L7 Flood Shield:** Edge-blocks referer-less & non-XHR combinatorial filter botnet attacks (`?q=`, `?order=`, `?orderby=`, `?filter_`, `?resultsPerPage=`, `?min_price=`, `?max_price=`) on PrestaShop, WooCommerce, and OpenCart before PHP/MySQL executes.
- **Layer 4B — Obsolete Spoofed Browser Blocker:** Blocks proxy botnets spoofing obsolete `Chrome/50–99` and `Firefox/40–89` User-Agents on dynamic routes.

## [v4.0.0] - 2026-12-05
### Added
- 3-Layer AI Bot Blocker & Traffic Reducer (OpenLiteSpeed `.htaccess` zero-PHP edge blocking for 49+ AI/SEO scrapers).
- Fail2Ban `cyberpanel-aibot` automated jail integration.
- Live AI Bot telemetry dashboard inside `/firewall/securityShield`.
- Verified whitelist protection for Googlebot, Bingbot, WhatsApp, and standard browsers.

## [v3.5.0] - 2026-11-25
### Added
- CyberPanel Pro Enterprise Suite (`pro_suite.py` + `proSuite.html`).
- Enhanced Security Shield dashboard UI and one-line auto-installer (`install.sh`).

## [v3.0.0] - 2026-11-25
### Added
- Initial release of CyberPanel Security Shield & CPU Guard with Linux rootkit & high-CPU process protection.