<p align="right"><strong>Dil / Language:</strong> <a href="README.md">🇬🇧 English</a> · <strong>🇹🇷 Türkçe</strong></p>

# CyberPanel Security Shield v4.2 & Pro Enterprise Suite (Açık Kaynak)

![CyberPanel Security Shield v4.2 — Canlı SOC İzleme ve Dünya Saldırı Haritası](docs/images/ui-soc-world-map-v420.jpg)

**CyberPanel + OpenLiteSpeed** sunucular için geliştirilmiş **ücretsiz, açık kaynaklı ve denetlenebilir** güvenlik, canlı SOC izleme ve kurumsal yönetim paketi.

Bu depo iki ana modülü kapsar:
1. **Security Shield & CPU Guard v4.2** — İsteğe Bağlı 3 Modlu Canlı Saldırı & Trafik İzleme (SOC) Ekranı, 4 Katmanlı Yapay Zeka Bot & E-Ticaret L7 Flood Kalkanı, Linux Rootkit/Malware Tarayıcı, Canlı CPU/RAM Koruyucu ve Fail2Ban Entegrasyonu.
2. **CyberPanel Pro Enterprise Suite v3.5** — Ücretli eklentilere ücretsiz açık kaynak alternatif: WordPress Yöneticisi, Yedekleme, Güvenlik Tarayıcı ve Sunucu Operasyon Merkezi.

> Resmi proje sayfası ve teknik dokümantasyon: **[tayfuntaskin.com.tr/yazilimlar](https://tayfuntaskin.com.tr/yazilimlar)**

---

## v4.2.0 Yeniliği — İsteğe Bağlı Canlı Saldırı & Trafik İzleme (SOC) Ekranı

CyberPanel → `/firewall/securityShield` sayfasından tüm domainlerinize gelen saldırıları ve anlık HTTP trafiğini **sıfır boşta CPU yüküyle** izleyin. İzleme ekranı kapalıyken hiçbir arka plan sorgusu çalışmaz; yalnızca açtığınızda başlar ve kapattığınızda (`ESC`) tamamen durur.

### 3 Farklı SOC Görünüm Modu
- **🌍 Dünya Haritası Modu (`map`):** Harici CDN kullanmadan HTML5 Canvas üzerinde çizilen koyu SOC dünya haritası, saldırı kaynaklarından sunucuya uzanan animasyonlu parabolik yaylar (`403` engellenenler kırmızı, `200` normal trafik yeşil), canlı hedef radarı, **En Çok Saldıran Ülkeler** ve tek tıkla Fail2Ban engelleme destekli **En Çok Saldıran IP'ler** listesi.
- **💻 Komut Satırı / CLI Modu (`cli`):** Gerçek Linux `tail -f` terminal görünümünde canlı log akışı; HTTP durum kodlarına ve tehdit sınıflarına (`AI_BOT`, `FACETED_FLOOD`, `SPOOFED_BOTNET`, `NOT_FOUND`, `NORMAL`) göre renkli rozetler, domain ve tehdit filtresi, Duraklat/Devam Et, Temizle ve satır içinden tek tıkla **`[BAN]`** aksiyonu.
- **📊 Hibrit SOC Modu (`hybrid`):** Üstte canlı Dünya Saldırı Haritası, altta eşzamanlı Komut Satırı (CLI) log akışı.

![CyberPanel Security Shield v4.2 — Canlı Komut Satırı CLI Modu](docs/images/ui-soc-cli-terminal-v420.jpg)

---

## Temel Güvenlik Katmanları

### 1. 3 Katmanlı Yapay Zeka (AI) Bot Engelleyici & Trafik Azaltıcı (v4.0+)
- **Katman 1 — OpenLiteSpeed Uç (`.htaccess`) Engelleme:** 49+ yapay zeka veri kazıyıcı ve agresif SEO botunu (`GPTBot`, `ClaudeBot`, `Bytespider`, `CCBot`, `Amazonbot`, `Meta-ExternalAgent`, `AhrefsBot`, `SemrushBot` vb.) **PHP ve MySQL hiç tetiklenmeden** `HTTP 403` ile keserek bant genişliği ve CPU yükünü ciddi oranda düşürür.
- **Katman 2 — Fail2Ban `cyberpanel-aibot` Jail:** Israrcı bot IP'lerini güvenlik duvarı seviyesinde otomatik banlar.
- **Katman 3 — Canlı Telemetri Paneli (`/firewall/securityShield`):** Anlık engellenen bot dağılımı, tasarruf edilen trafik tahmini ve tek tıkla kural güncelleme.
- **Arama Motoru & Gerçek Kullanıcı Beyaz Listesi:** `Googlebot`, `Bingbot`, `WhatsApp`, `YandexBot` ve gerçek tarayıcılar (`HTTP 200`) kesintisiz erişmeye devam eder.

![AI Bot Engelleyici Arayüzü](docs/images/ui-ai-bot-blocker-v4.jpg)

### 2. Katman 4 — E-Ticaret Faceted Search & Sahte Botnet L7 Flood Kalkanı (v4.1+)
- **Referer'sız Filtre Flood Engelleme:** PrestaShop, WooCommerce ve OpenCart mağazalarında kombinasyonel filtre URL'lerine (`?q=`, `?order=`, `?orderby=`, `?filter_`, `?min_price=`, `?max_price=`, `?resultsPerPage=`) saldıran dönen proxy botnetlerini OpenLiteSpeed ucunda (`0ms` PHP, `0` MySQL sorgusu) `HTTP 403` ile keser.
- **Eski Sürüm Sahte Tarayıcı Engelleyici:** Dinamik sayfalarda `Chrome/50–99` ve `Firefox/40–89` taklidi yapan botnetleri engellerken güncel gerçek tarayıcıları etkilemez.

### 3. Security Shield & CPU Guard
- Derin Linux rootkit ve gizli süreç tarayıcı (gsocket, `/proc` bind mount, şüpheli ikili dosyalar)
- Yüksek CPU / RAM tüketen kaçak süreçlere karşı otomatik koruma

![Security Shield Arayüzü](docs/images/ui-security-shield.jpg)

### 4. Pro Enterprise Suite v3.5
- CyberPanel ücretli eklentilerine ücretsiz açık kaynak alternatif (WordPress toplu yönetim, yedekleme, sunucu optimizasyonu)

![Pro Enterprise Suite Arayüzü](docs/images/ui-pro-enterprise-suite.jpg)

---

## Tek Satır Otomatik Kurulum ve v4.2.0 Güncelleme (Ubuntu / AlmaLinux + CyberPanel)

Temiz kurulum veya mevcut kurulumu **v4.2.0** sürümüne yükseltmek için:

```bash
curl -fsSL https://tayfuntaskin.com.tr/assets/downloads/cyberpanel-security-shield/install.txt | sudo bash
```

Veya yerel olarak klonlayıp kurabilirsiniz:

```bash
git clone https://github.com/tayfun476/cyberpanel-security-shield.git
cd cyberpanel-security-shield
sudo bash install.sh
```

---

## Geliştirici ve Lisans

- **Geliştirici:** [Tayfun Taşkın](https://tayfuntaskin.com.tr)
- **Lisans:** [MIT Lisansı](LICENSE) — **Tayfun Taşkın** geliştirici imzası silinmemek şartı ile ücretsiz olarak kullanılabilir ve paylaşılabilir.