# Changelog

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