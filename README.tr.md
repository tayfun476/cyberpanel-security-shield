<p align="right"><strong>Dil / Language:</strong> <a href="README.md">🇬🇧 English</a> · <strong>🇹🇷 Türkçe</strong></p>

# CyberPanel Security Shield v4.1 & Pro Enterprise Suite (Open Source)

![CyberPanel Security Shield v4.1 — AI Bot Blocker & Traffic Reducer](docs/images/cover-v4-ai-bot-shield.jpg)

CyberPanel + OpenLiteSpeed sunucuları için geliştirilmiş **ücretsiz, açık kaynaklı, denetlenebilir** güvenlik ve kurumsal yönetim eklenti paketi.

Bu depo iki ana modülü tek çatı altında sunar:
1. **Security Shield & CPU Guard v4.1** — 3 Katmanlı Yapay Zeka (AI) Bot Engelleyici & Trafik Azaltıcı, Rootkit/Malware Tarayıcı, Canlı CPU/RAM Koruması ve Fail2Ban Entegrasyonu.
2. **CyberPanel Pro Enterprise Suite v3.5** — Ücretli eklentilere açık kaynak alternatif: WordPress Toplu Yönetici, Yedekleme, Güvenlik Tarama ve Sunucu Operasyon Merkezi.

> Resmi proje sayfası ve detaylı teknik belgeler: **[tayfuntaskin.com.tr/yazilimlar](https://tayfuntaskin.com.tr/yazilimlar)**

---

## Özellikler

### 1. 3 Katmanlı Yapay Zeka (AI) Bot Engelleyici & Trafik Azaltıcı (v4.1)
- **Katman 1 — OpenLiteSpeed Edge (`.htaccess`) Bloklama:** 49+ yapay zeka kazıyıcı ve agresif SEO botunu (`GPTBot`, `ClaudeBot`, `Bytespider`, `CCBot`, `Amazonbot`, `Meta-ExternalAgent`, `AhrefsBot`, `SemrushBot` vb.) **PHP/MySQL hiç tetiklenmeden** `HTTP 403` ile keser; trafik ve CPU kullanımını dramatik biçimde düşürür.
- **Katman 2 — Fail2Ban `cyberpanel-aibot` Jail:** Agresif bot IP'lerini sunucu güvenlik duvarı düzeyinde otomatik banlar.
- **Katman 3 — Canlı Telemetri Arayüzü (`/firewall/securityShield`):** Engellenen bot dağılımı, kurtarılan bant genişliği tahmini ve tek tıkla kural güncelleme.
- **Güvenli Arama Motoru Beyaz Listesi:** `Googlebot`, `Bingbot`, `WhatsApp`, `YandexBot` ve gerçek tarayıcılar (`HTTP 200`) hiçbir şekilde etkilenmez.

![AI Bot Blocker v4.1 Arayüzü](docs/images/ui-ai-bot-blocker-v4.jpg)

### 1B. Katman 4 — E-Ticaret Filtre & Sahte Tarayıcı Botnet L7 Saldırı Kalkanı (v4.1.0 YENİ)
- **Referer'sız Filtre Flood Engeli:** PrestaShop, WooCommerce ve OpenCart mağazalarında `?q=`, `?order=`, `?orderby=`, `?filter_`, `?min_price=`, `?max_price=`, `?resultsPerPage=` gibi milyonlarca filtre kombinasyonuna proxy botnet ile saldıran istekleri OpenLiteSpeed kenar katmanında (0ms PHP, 0 MySQL) **`HTTP 403`** ile keser; site içi gerçek müşteri filtrelemelerine dokunmaz.
- **Eski Sahte Tarayıcı Botnet Engeli:** Dinamik PHP sayfalarına eski sahte `Chrome/50–99` ve `Firefox/40–89` User-Agent ile saldıran botnet isteklerini kenarda engeller.

### 2. Security Shield & CPU Guard
- Linux Rootkit & şüpheli süreç (gsocket, gizli `/proc` bind mount vb.) taraması
- Yüksek CPU / RAM tüketen süreçleri otomatik tespit ve koruma eşikleri
- Tek panelden güvenlik sertleştirme ve anlık sunucu sağlık metrikleri

![Security Shield Arayüzü](docs/images/ui-security-shield.jpg)

### 3. Pro Enterprise Suite v3.5
- CyberPanel ücretli eklentilerine açık kaynaklı kurumsal alternatif
- Toplu WordPress güvenlik & güncelleme yönetimi, yedekleme ve hızlı sunucu bakımı

![Pro Enterprise Suite Arayüzü](docs/images/ui-pro-enterprise-suite.jpg)

---

## Tek Komutla Otomatik Kurulum (Ubuntu / AlmaLinux + CyberPanel)

Root SSH bağlantısı üzerinden aşağıdaki komutu çalıştırarak tüm modülleri otomatik kurabilirsiniz:

```bash
curl -fsSL https://tayfuntaskin.com.tr/assets/downloads/cyberpanel-security-shield/install.txt | sudo bash
```

Veya bu repoyu klonlayarak yerel kurulum yapabilirsiniz:

```bash
git clone https://github.com/tayfun476/cyberpanel-security-shield.git
cd cyberpanel-security-shield
sudo bash install.sh
```

---

## Dizin Yapısı

```text
cyberpanel-security-shield/
├── install.sh                  # Otomatik kurulum betiği
├── src/
│   ├── security_guard.py       # Security Shield, CPU Guard & 3 Katmanlı AI Bot Engelleyici v4.1
│   └── pro_suite.py            # CyberPanel Pro Enterprise Suite v3.5 backend
├── templates/
│   ├── securityShield.html     # CyberPanel Security Shield Django arayüzü
│   └── proSuite.html           # CyberPanel Pro Enterprise Suite Django arayüzü
├── docs/images/                # Ekran görüntüleri ve kapak görselleri
├── CHANGELOG.md                # Sürüm geçmişi
└── LICENSE                     # MIT Lisansı
```

---

## Sürüm Geçmişi

- **v4.1.0** — 3 Katmanlı Yapay Zeka (AI) Bot Engelleyici & Trafik Azaltıcı (OpenLiteSpeed Edge + Fail2Ban + Canlı Telemetri UI)
- **v3.5.0** — CyberPanel Pro Enterprise Suite tam panel entegrasyonu ve yenilenmiş arayüz
- **v3.0.0** — Security Shield, Rootkit tarama ve CPU Guard çekirdek modülü

---

## Geliştirici & Lisans

- **Geliştirici:** [Tayfun Taşkın](https://tayfuntaskin.com.tr)
- **Lisans:** [MIT License](LICENSE)