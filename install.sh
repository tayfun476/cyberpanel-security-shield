#!/bin/bash
# ==============================================================================
# CyberPanel Security Shield, CPU Guard & AI Bot Blocker v4.0 - Oto Kurulum
# Mimari & Geliştirici: TAYFUN TAŞKIN (https://tayfuntaskin.com.tr)
# ==============================================================================
set -e

echo "======================================================================"
echo "  CyberPanel Security Shield & AI Bot Engelleyici v4.0"
echo "  Geliştirici: TAYFUN TAŞKIN — https://tayfuntaskin.com.tr"
echo "======================================================================"

if [ "$(id -u)" -ne 0 ]; then
    echo "[HATA] Bu kurulum betiği root yetkisiyle çalıştırılmalıdır (sudo bash)!"
    exit 1
fi

BASE_URL="https://tayfuntaskin.com.tr/assets/downloads/cyberpanel-security-shield"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || echo /tmp)"

mkdir -p /usr/local/CyberCP/firewall/templates/firewall
mkdir -p /usr/local/CyberCP/securityGuardData/quarantine
mkdir -p /home/backup/pro_snapshots

echo "[1/5] Modül dosyaları (v4.0) indiriliyor ve kuruluyor..."
for f in security_guard.py pro_suite.py; do
    if [ -f "$SCRIPT_DIR/$f" ] && [ "$SCRIPT_DIR" != "/tmp" ]; then
        cp "$SCRIPT_DIR/$f" "/usr/local/CyberCP/firewall/$f"
    else
        curl -fsSL "$BASE_URL/$f" -o "/usr/local/CyberCP/firewall/$f"
    fi
    chmod +x "/usr/local/CyberCP/firewall/$f"
done

for t in securityShield.html proSuite.html; do
    if [ -f "$SCRIPT_DIR/$t" ] && [ "$SCRIPT_DIR" != "/tmp" ]; then
        cp "$SCRIPT_DIR/$t" "/usr/local/CyberCP/firewall/templates/firewall/$t"
    else
        curl -fsSL "$BASE_URL/$t" -o "/usr/local/CyberCP/firewall/templates/firewall/$t"
    fi
done

chown -R cyberpanel:cyberpanel /usr/local/CyberCP/securityGuardData /home/backup/pro_snapshots 2>/dev/null || true
chmod -R 755 /usr/local/CyberCP/securityGuardData /home/backup/pro_snapshots

echo "[2/5] Sudoers ve güvenlik izinleri yapılandırılıyor..."
cat << 'EOF_SUDO' > /etc/sudoers.d/cyberpanel_pro_suite
cyberpanel ALL=(root) NOPASSWD: /usr/bin/python3 /usr/local/CyberCP/firewall/security_guard.py *
cyberpanel ALL=(root) NOPASSWD: /usr/bin/python3 /usr/local/CyberCP/firewall/pro_suite.py *
EOF_SUDO
chmod 440 /etc/sudoers.d/cyberpanel_pro_suite

echo "[3/5] Security Shield & AI Bot Engelleyici (49+ Bot Kuralı) aktifleştiriliyor..."
python3 /usr/local/CyberCP/firewall/security_guard.py --init
python3 /usr/local/CyberCP/firewall/security_guard.py --apply-ai-bots
python3 /usr/local/CyberCP/firewall/pro_suite.py --webscan >/dev/null 2>&1 || true

echo "[4/5] 3 Dakikalık Otomatik Cron Koruması kuruluyor..."
cat << 'EOF_CRON' > /etc/cron.d/cyberpanel-security-guard
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
*/3 * * * * root /usr/bin/python3 /usr/local/CyberCP/firewall/security_guard.py --cron >/dev/null 2>&1 && /usr/bin/python3 /usr/local/CyberCP/firewall/pro_suite.py --cron >/dev/null 2>&1
EOF_CRON
chmod 644 /etc/cron.d/cyberpanel-security-guard

echo "[5/5] CyberPanel (lscpd) ve OpenLiteSpeed servisleri yenileniyor..."
pkill -9 -f lswsgi 2>/dev/null || true
systemctl restart lscpd

echo "======================================================================"
echo "  KURULUM TAMAMLANDI! — v4.0 AI Bot Engelleyici Aktif"
echo "  Geliştirici: Tayfun Taşkın (https://tayfuntaskin.com.tr)"
echo "  Panel Erişimi: https://<SUNUCU_IP>:8090/firewall/securityShield"
echo "======================================================================"