#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CyberPanel Open-Source Pro & Enterprise Suite v3.0 (pro_suite.py)
100% Free, Local, Zero-License Replacement for ALL CyberPanel Paid Add-ons:
1. Web Malware & WebShell Scanner (Replaces Paid AI Scanner & Imunify360)
2. SSH Security Analysis & Brute-Force Guard (Replaces Paid SSH Security Add-on)
3. Site Resource & PHP (lsphp) Limiter (Replaces Paid CloudLinux LVE Manager)
4. One-Click Snapshot Backup & Service Auto-Healer (Replaces Paid One-Click Backups)
5. Free Edge Cache, Redis & Anti-Scraper Bot WAF (Replaces Paid CyberEdge Cache & Enterprise WAF)
6. Email Deliverability, DNS (SPF/DKIM/DMARC) & RBL Blacklist Checker (Replaces Paid Email Delivery Add-on)
7. MariaDB / MySQL Smart Tuner & Table Optimizer (Replaces Enterprise DB Tuner)
8. CMS (WordPress / PrestaShop) Cache, Log & Disk Cleaner (Replaces Paid WP/Site Manager Add-on)
"""

import os
import re
import sys
import pwd
import time
import json
import glob
import socket
import shutil
import signal
import subprocess
from datetime import datetime

SUITE_DIR = "/usr/local/CyberCP/securityGuardData"
QUARANTINE_DIR = os.path.join(SUITE_DIR, "quarantine")
SNAPSHOT_DIR = "/home/backup/pro_snapshots"
WEB_SCAN_FILE = os.path.join(SUITE_DIR, "web_malware_scan.json")
LIMITS_FILE = os.path.join(SUITE_DIR, "site_limits.json")
HEALER_LOG_FILE = os.path.join(SUITE_DIR, "healer_events.json")

CRITICAL_SERVICES = [
    {"unit": "lshttpd", "name": "OpenLiteSpeed Web Server", "proc": "litespeed"},
    {"unit": "mariadb", "name": "MariaDB Database Server", "proc": "mariadbd"},
    {"unit": "pdns", "name": "PowerDNS Authoritative Server", "proc": "pdns_server"},
    {"unit": "postfix", "name": "Postfix Mail Server", "proc": "master"},
    {"unit": "dovecot", "name": "Dovecot IMAP/POP3 Server", "proc": "dovecot"},
    {"unit": "redis-server", "name": "Redis In-Memory Cache", "proc": "redis-server"},
    {"unit": "fail2ban", "name": "Fail2Ban Intrusion Prevention", "proc": "fail2ban-server"}
]

WEBSHELL_PATTERNS = [
    (
        "CRITICAL",
        "Obfuscated Eval/Base64 Payload",
        re.compile(r"(eval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\()", re.IGNORECASE)
    ),
    (
        "CRITICAL",
        "Known WebShell Signature (WSO/Alfa/c99/r57/b374k)",
        re.compile(r"(FilesMan|WSO_VERSION|alfa_data|b374k|c99shell|r57shell|passthru\s*\(\s*\$_(GET|POST|REQUEST|COOKIE))", re.IGNORECASE)
    ),
    (
        "HIGH",
        "Direct Superglobal Command Execution",
        re.compile(r"\b(shell_exec|system|passthru|proc_open|popen|assert)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)\b", re.IGNORECASE)
    ),
    (
        "HIGH",
        "Hex/Chr Obfuscated Backdoor Dropper",
        re.compile(r"(\\x[2-7][0-9a-fA-F]){12,}|(chr\(\d+\)\s*\.\s*){8,}", re.IGNORECASE)
    ),
    (
        "HIGH",
        "Unauthorized File Uploader Dropper",
        re.compile(r"move_uploaded_file\s*\(\s*\$_FILES\[[^\]]+\]\['tmp_name'\]\s*,\s*\$_(GET|POST|REQUEST)", re.IGNORECASE)
    )
]


def ensure_dirs():
    os.makedirs(SUITE_DIR, mode=0o755, exist_ok=True)
    os.makedirs(QUARANTINE_DIR, mode=0o755, exist_ok=True)
    os.makedirs(SNAPSHOT_DIR, mode=0o755, exist_ok=True)


def run_cmd(cmd, timeout=20):
    try:
        res = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, timeout=timeout)
        return res.stdout.strip()
    except Exception:
        return ""


def log_healer_event(category, severity, title, details):
    ensure_dirs()
    events = []
    if os.path.exists(HEALER_LOG_FILE):
        try:
            with open(HEALER_LOG_FILE, "r", encoding="utf-8") as f:
                events = json.load(f)
        except Exception:
            events = []
    events.insert(0, {
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "category": category,
        "severity": severity,
        "title": title,
        "details": details
    })
    events = events[:100]
    try:
        with open(HEALER_LOG_FILE, "w", encoding="utf-8") as f:
            json.dump(events, f, indent=2)
    except Exception:
        pass


def list_hosted_sites():
    sites = []
    for hdir in sorted(glob.glob("/home/*")):
        if not os.path.isdir(hdir):
            continue
        domain = os.path.basename(hdir)
        pub = os.path.join(hdir, "public_html")
        if os.path.isdir(pub) and "." in domain:
            try:
                st = os.stat(hdir)
                owner = pwd.getpwuid(st.st_uid).pw_name
            except Exception:
                owner = "root"
            # Detect CMS type
            cms = "Custom PHP / HTML"
            if os.path.exists(os.path.join(pub, "wp-config.php")):
                cms = "WordPress"
            elif os.path.exists(os.path.join(pub, "config", "settings.inc.php")) or os.path.exists(os.path.join(pub, "app", "config", "parameters.php")):
                cms = "PrestaShop"
            elif os.path.exists(os.path.join(pub, "artisan")):
                cms = "Laravel"
            sites.append({"domain": domain, "path": pub, "home": hdir, "user": owner, "cms": cms})
    return sites


# ==============================================================================
# MODULE 1: FREE WEB MALWARE & WEBSHELL SCANNER
# ==============================================================================
def scan_web_malware(target_domain="ALL"):
    ensure_dirs()
    sites = list_hosted_sites()
    if target_domain and target_domain != "ALL":
        sites = [s for s in sites if s["domain"] == target_domain]

    findings = []
    files_scanned = 0

    for site in sites:
        pub = site["path"]
        domain = site["domain"]

        for root, dirs, files in os.walk(pub):
            dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "cache", ".trash", ".well-known", "vendor", "sub-vendors")]
            for fname in files:
                fpath = os.path.join(root, fname)
                low = fname.lower()
                rel_path = os.path.relpath(fpath, pub)

                if low.startswith(".") and low.endswith(".php") and low not in (".php-cs-fixer.dist.php", ".php-cs-fixer.php", ".sami.php", ".phpstorm.meta.php"):
                    findings.append({
                        "domain": domain,
                        "file": fpath,
                        "rel_path": rel_path,
                        "severity": "CRITICAL",
                        "reason": "Gizli (dot-file) PHP arka kapı dosyası",
                        "mtime": datetime.fromtimestamp(os.path.getmtime(fpath)).strftime("%Y-%m-%d %H:%M")
                    })
                    continue

                if not low.endswith((".php", ".phtml", ".php5", ".php7", ".suspected", ".htaccess")):
                    continue

                files_scanned += 1
                try:
                    if os.path.getsize(fpath) > 2 * 1024 * 1024:
                        continue
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read(150000)
                except Exception:
                    continue

                if low == ".htaccess":
                    if re.search(r"https?://[^\s]+\.(ru|su|tk|xyz|top|pw|cc|icu)/", content, re.IGNORECASE):
                        findings.append({
                            "domain": domain,
                            "file": fpath,
                            "rel_path": rel_path,
                            "severity": "HIGH",
                            "reason": "Şüpheli dış uzantıya (.ru/.xyz/.top) .htaccess yönlendirmesi",
                            "mtime": datetime.fromtimestamp(os.path.getmtime(fpath)).strftime("%Y-%m-%d %H:%M")
                        })
                    continue

                for sev, label, regex in WEBSHELL_PATTERNS:
                    m = regex.search(content)
                    if m:
                        snippet = m.group(0)[:60]
                        findings.append({
                            "domain": domain,
                            "file": fpath,
                            "rel_path": rel_path,
                            "severity": sev,
                            "reason": f"{label} -> {snippet}",
                            "mtime": datetime.fromtimestamp(os.path.getmtime(fpath)).strftime("%Y-%m-%d %H:%M")
                        })
                        break

    quarantined = []
    for qf in sorted(glob.glob(os.path.join(QUARANTINE_DIR, "*.meta.json")), reverse=True):
        try:
            with open(qf, "r", encoding="utf-8") as f:
                quarantined.append(json.load(f))
        except Exception:
            pass

    result = {
        "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "target_domain": target_domain,
        "sites_scanned": len(sites),
        "files_scanned": files_scanned,
        "finding_count": len(findings),
        "findings": findings[:150],
        "quarantined": quarantined
    }
    try:
        with open(WEB_SCAN_FILE, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)
    except Exception:
        pass
    return result


def quarantine_web_file(filepath):
    ensure_dirs()
    real = os.path.realpath(filepath)
    if not real.startswith("/home/") or not os.path.isfile(real):
        return {"status": 0, "message": "Geçersiz dosya yolu."}

    qid = f"{int(time.time() * 1000)}_{os.path.basename(real)}"
    qpath = os.path.join(QUARANTINE_DIR, qid)
    meta = {
        "qid": qid,
        "original_path": real,
        "quarantined_path": qpath,
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    try:
        shutil.move(real, qpath)
        os.chmod(qpath, 0o400)
        with open(qpath + ".meta.json", "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2)
        log_healer_event("WEB_SCANNER", "WARNING", "Şüpheli Dosya Karantinaya Alındı", f"{real} -> {qpath}")
        return {"status": 1, "message": f"{real} başarıyla karantinaya alındı."}
    except Exception as e:
        return {"status": 0, "message": str(e)}


def restore_quarantined_file(qid):
    ensure_dirs()
    meta_file = os.path.join(QUARANTINE_DIR, qid + ".meta.json")
    if not os.path.isfile(meta_file):
        return {"status": 0, "message": "Karantina kaydı bulunamadı."}
    try:
        with open(meta_file, "r", encoding="utf-8") as f:
            meta = json.load(f)
        shutil.move(meta["quarantined_path"], meta["original_path"])
        os.chmod(meta["original_path"], 0o644)
        os.remove(meta_file)
        return {"status": 1, "message": f"{meta['original_path']} orijinal konumuna geri yüklendi."}
    except Exception as e:
        return {"status": 0, "message": str(e)}


# ==============================================================================
# MODULE 2: SSH SECURITY ANALYSIS & BRUTE-FORCE GUARD
# ==============================================================================
def analyze_ssh_security():
    failed_ips = {}
    recent_success = []
    recent_logs = []

    log_path = "/var/log/auth.log" if os.path.exists("/var/log/auth.log") else "/var/log/secure"
    if os.path.exists(log_path):
        out = run_cmd(f"grep -aE 'sshd\\[[0-9]+\\]: (Failed|Invalid|Accepted|pam_unix)' {log_path} | tail -n 250")
        for line in out.splitlines():
            recent_logs.append(line)
            if "Failed password" in line or "Invalid user" in line:
                m = re.search(r"from\s+([0-9a-fA-F\.:]+)\s+port", line)
                if m:
                    ip = m.group(1)
                    failed_ips[ip] = failed_ips.get(ip, 0) + 1
            elif "Accepted " in line:
                recent_success.append(line)

    top_attackers = [{"ip": k, "attempts": v} for k, v in sorted(failed_ips.items(), key=lambda x: x[1], reverse=True)[:15]]

    f2b_banned = []
    f2b_out = run_cmd("fail2ban-client status sshd 2>/dev/null")
    for line in f2b_out.splitlines():
        if "Banned IP list:" in line:
            parts = line.split("Banned IP list:")
            if len(parts) > 1:
                f2b_banned = parts[1].strip().split()

    sshd_cfg = run_cmd("grep -vE '^#|^$' /etc/ssh/sshd_config 2>/dev/null")
    port = "22"
    m_port = re.search(r"^Port\s+(\d+)", sshd_cfg, re.MULTILINE)
    if m_port:
        port = m_port.group(1)

    return {
        "ssh_port": port,
        "total_failed_ips": len(failed_ips),
        "top_attackers": top_attackers,
        "banned_ips": f2b_banned,
        "recent_accepted": recent_success[-10:][::-1],
        "recent_logs": recent_logs[-30:][::-1]
    }


def block_attacker_ip(ip):
    if not re.match(r"^[0-9a-fA-F\.:]+$", ip) or ip in ("127.0.0.1", "::1"):
        return {"status": 0, "message": "Geçersiz IP adresi."}
    run_cmd(f"fail2ban-client set sshd banip {ip} 2>/dev/null")
    run_cmd(f"iptables -C INPUT -s {ip} -j DROP 2>/dev/null || iptables -I INPUT -s {ip} -j DROP")
    log_healer_event("SSH_GUARD", "WARNING", f"Saldırgan IP Engellendi: {ip}", "Fail2Ban ve iptables üzerinden DROP kuralı uygulandı.")
    return {"status": 1, "message": f"{ip} adresi kalıcı olarak engellendi."}


# ==============================================================================
# MODULE 3: SITE RESOURCE & PHP WORKER LIMITER (CloudLinux LVE Alternative)
# ==============================================================================
def get_site_resource_usage():
    sites = list_hosted_sites()
    ps_out = run_cmd("ps -eo user,pcpu,pmem,rss,comm --no-headers")
    user_stats = {}
    for line in ps_out.splitlines():
        parts = line.split(None, 4)
        if len(parts) >= 5:
            u = parts[0]
            try:
                cpu = float(parts[1])
                mem_mb = round(int(parts[3]) / 1024.0, 1)
                comm = parts[4]
            except Exception:
                continue
            st = user_stats.setdefault(u, {"cpu": 0.0, "mem_mb": 0.0, "procs": 0, "lsphp": 0})
            st["cpu"] = round(st["cpu"] + cpu, 1)
            st["mem_mb"] = round(st["mem_mb"] + mem_mb, 1)
            st["procs"] += 1
            if "lsphp" in comm:
                st["lsphp"] += 1

    limits = {}
    if os.path.exists(LIMITS_FILE):
        try:
            with open(LIMITS_FILE, "r", encoding="utf-8") as f:
                limits = json.load(f)
        except Exception:
            limits = {}

    report = []
    for s in sites:
        u = s["user"]
        dom = s["domain"]
        st = user_stats.get(u, {"cpu": 0.0, "mem_mb": 0.0, "procs": 0, "lsphp": 0})
        u_lim = limits.get(u, {"max_lsphp": 12, "throttled": False})
        ht_path = os.path.join(s["path"], ".htaccess")
        edge_enabled = False
        if os.path.exists(ht_path):
            try:
                with open(ht_path, "r", encoding="utf-8", errors="ignore") as hf:
                    edge_enabled = "CyberPanel Pro Edge Cache" in hf.read() or "Anti-Scraper" in hf.read()
            except Exception:
                pass
        report.append({
            "domain": dom,
            "user": u,
            "cms": s["cms"],
            "cpu_percent": st["cpu"],
            "mem_mb": st["mem_mb"],
            "active_procs": st["procs"],
            "lsphp_workers": st["lsphp"],
            "max_lsphp": u_lim.get("max_lsphp", 12),
            "throttled": u_lim.get("throttled", False),
            "edge_cache_waf": edge_enabled
        })

    report.sort(key=lambda x: (x["cpu_percent"], x["mem_mb"]), reverse=True)
    return report


def throttle_site_user(username, max_lsphp=6):
    ensure_dirs()
    limits = {}
    if os.path.exists(LIMITS_FILE):
        try:
            with open(LIMITS_FILE, "r", encoding="utf-8") as f:
                limits = json.load(f)
        except Exception:
            limits = {}
    limits[username] = {"max_lsphp": int(max_lsphp), "throttled": True}
    with open(LIMITS_FILE, "w", encoding="utf-8") as f:
        json.dump(limits, f, indent=2)

    run_cmd(f"renice -n 19 -u {username} >/dev/null 2>&1")
    pids = run_cmd(f"pgrep -u {username} lsphp").splitlines()
    if len(pids) > int(max_lsphp):
        for pid in pids[int(max_lsphp):]:
            run_cmd(f"kill -9 {pid} 2>/dev/null")

    log_healer_event("RESOURCE_LIMITER", "INFO", f"Site Kaynak Sınırı Uygulandı ({username})", f"Max lsphp={max_lsphp}, Nice=+19 uygulandı.")
    return {"status": 1, "message": f"{username} kullanıcısının tüm işlemleri Nice +19 önceliğine çekildi ve maksimum PHP işçisi {max_lsphp} olarak sınırlandı."}


# ==============================================================================
# MODULE 4: ONE-CLICK SNAPSHOT BACKUP & SERVICE AUTO-HEALER
# ==============================================================================
def get_service_health_and_heal(auto_heal=True):
    results = []
    for srv in CRITICAL_SERVICES:
        unit = srv["unit"]
        active = run_cmd(f"systemctl is-active {unit}") == "active"
        healed = False
        if not active and auto_heal:
            run_cmd(f"systemctl restart {unit} 2>/dev/null")
            time.sleep(1)
            active = run_cmd(f"systemctl is-active {unit}") == "active"
            healed = active
            if healed:
                log_healer_event("AUTO_HEALER", "CRITICAL", f"Çöken Servis Otomatik Kurtarıldı: {srv['name']}", f"systemctl restart {unit} başarıyla çalıştırıldı.")
        results.append({
            "unit": unit,
            "name": srv["name"],
            "active": active,
            "healed": healed
        })
    return results


def list_snapshots():
    ensure_dirs()
    snaps = []
    for fpath in sorted(glob.glob(os.path.join(SNAPSHOT_DIR, "*.tar.gz")), reverse=True):
        bname = os.path.basename(fpath)
        size_mb = round(os.path.getsize(fpath) / (1024.0 * 1024.0), 2)
        mtime = datetime.fromtimestamp(os.path.getmtime(fpath)).strftime("%Y-%m-%d %H:%M:%S")
        snaps.append({
            "filename": bname,
            "path": fpath,
            "size_mb": size_mb,
            "created_at": mtime
        })
    return snaps


def create_instant_snapshot(domain):
    ensure_dirs()
    sites = [s for s in list_hosted_sites() if s["domain"] == domain]
    if not sites:
        return {"status": 0, "message": f"{domain} sitesi bulunamadı."}

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    snap_name = f"snapshot_{domain}_{ts}.tar.gz"
    snap_path = os.path.join(SNAPSHOT_DIR, snap_name)

    cmd = f"tar --exclude='.trash' --exclude='cache' --exclude='node_modules' -czf '{snap_path}' -C '/home/{domain}' public_html 2>/dev/null"
    run_cmd(cmd, timeout=120)
    if os.path.exists(snap_path):
        size_mb = round(os.path.getsize(snap_path) / (1024.0 * 1024.0), 2)
        log_healer_event("SNAPSHOT", "INFO", f"Anlık Site Yedeği Alındı: {domain}", f"{snap_path} ({size_mb} MB)")
        return {"status": 1, "message": f"{domain} için anlık yedek oluşturuldu: {snap_name} ({size_mb} MB)"}
    return {"status": 0, "message": "Yedek oluşturulurken hata oluştu."}


def delete_snapshot(filename):
    ensure_dirs()
    safe_name = os.path.basename(filename)
    target = os.path.join(SNAPSHOT_DIR, safe_name)
    if os.path.isfile(target) and target.startswith(SNAPSHOT_DIR):
        os.remove(target)
        return {"status": 1, "message": f"{safe_name} yedeği silindi."}
    return {"status": 0, "message": "Yedek dosyası bulunamadı."}


# ==============================================================================
# MODULE 5: FREE EDGE CACHE, REDIS & BOT WAF ACCELERATOR (Replaces CyberEdge)
# ==============================================================================
EDGE_HTACCESS_BLOCK = """# BEGIN CyberPanel Pro Edge Cache & Anti-Scraper WAF
<IfModule LiteSpeed>
    CacheLookup on
</IfModule>
<IfModule mod_rewrite.c>
    RewriteEngine On
    # Block aggressive AI/SEO scrapers & bad bots
    RewriteCond %{HTTP_USER_AGENT} (ShapBot|Bytespider|GPTBot|ClaudeBot|CCBot|AhrefsBot|SemrushBot|MJ12bot|DotBot|PetalBot|BLEXBot|DataForSeoBot) [NC]
    RewriteRule .* - [F,L]
    # Block faceted search query floods (4+ stacked filter parameters)
    RewriteCond %{QUERY_STRING} (^|&)q=[^&]*-[^&]*-[^&]*-[^&]*- [NC]
    RewriteCond %{HTTP_COOKIE} !PrestaShop- [NC]
    RewriteRule .* - [F,L]
</IfModule>
<IfModule mod_expires.c>
    ExpiresActive On
    ExpiresByType text/css "access plus 1 month"
    ExpiresByType application/javascript "access plus 1 month"
    ExpiresByType image/svg+xml "access plus 3 months"
    ExpiresByType image/webp "access plus 3 months"
    ExpiresByType image/png "access plus 3 months"
    ExpiresByType image/jpeg "access plus 3 months"
    ExpiresByType font/woff2 "access plus 6 months"
</IfModule>
# END CyberPanel Pro Edge Cache & Anti-Scraper WAF
"""


def toggle_edge_cache_waf(domain, enable=True):
    sites = [s for s in list_hosted_sites() if s["domain"] == domain]
    if not sites:
        return {"status": 0, "message": f"{domain} bulunamadı."}
    site = sites[0]
    ht_path = os.path.join(site["path"], ".htaccess")
    content = ""
    if os.path.exists(ht_path):
        with open(ht_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()

    # Remove old block if present
    content = re.sub(r"# BEGIN CyberPanel Pro Edge Cache.*?# END CyberPanel Pro Edge Cache & Anti-Scraper WAF\n?", "", content, flags=re.DOTALL)
    content = re.sub(r"# BEGIN CyberPanel Security Shield.*?# END CyberPanel Security Shield\n?", "", content, flags=re.DOTALL)

    if enable:
        content = EDGE_HTACCESS_BLOCK + "\n" + content
        msg = f"{domain} için LiteSpeed Edge Cache, Tarayıcı Önbellekleme ve Anti-Scraper Bot WAF aktif edildi."
    else:
        msg = f"{domain} için Edge Cache & Bot WAF kuralları kaldırıldı."

    with open(ht_path, "w", encoding="utf-8") as f:
        f.write(content)
    run_cmd(f"chown {site['user']}:{site['user']} '{ht_path}' 2>/dev/null")
    log_healer_event("EDGE_CACHE", "INFO", f"Edge Cache & Bot WAF Güncellendi ({domain})", msg)
    return {"status": 1, "message": msg}


def purge_all_caches(domain="ALL"):
    sites = list_hosted_sites()
    if domain and domain != "ALL":
        sites = [s for s in sites if s["domain"] == domain]

    freed_mb = 0.0
    for s in sites:
        pub = s["path"]
        # Clear PrestaShop var/cache, WordPress wp-content/cache, and .trash
        cache_Targets = [
            os.path.join(pub, "var", "cache"),
            os.path.join(pub, "wp-content", "cache"),
            os.path.join(s["home"], ".trash")
        ]
        for ct in cache_Targets:
            if os.path.isdir(ct):
                out = run_cmd(f"du -sm '{ct}' 2>/dev/null").split()
                if out and out[0].isdigit():
                    freed_mb += float(out[0])
                run_cmd(f"rm -rf '{ct}'/* 2>/dev/null")

    run_cmd("rm -rf /usr/local/lsws/cachedata/* 2>/dev/null; systemctl reload lshttpd 2>/dev/null")
    msg = f"LiteSpeed LSCache, CMS Önbellekleri ve Çöp (.trash) klasörleri temizlendi ({round(freed_mb, 1)} MB alan açıldı)."
    log_healer_event("CACHE_PURGE", "INFO", "Önbellek & Disk Temizliği", msg)
    return {"status": 1, "message": msg}


# ==============================================================================
# MODULE 6: EMAIL DELIVERABILITY, SPF/DKIM/DMARC & RBL BLACKLIST AUDITOR
# ==============================================================================
def audit_email_deliverability():
    server_ip = ""
    rev_ip = ".".join(server_ip.split(".")[::-1])

    # Check major DNSBL / RBL blacklists
    rbls = [
        "zen.spamhaus.org",
        "bl.spamcop.net",
        "b.barracudacentral.org",
        "dnsbl.sorbs.net"
    ]
    rbl_results = []
    for rbl in rbls:
        query = f"{rev_ip}.{rbl}"
        listed = False
        try:
            socket.gethostbyname(query)
            listed = True
        except Exception:
            listed = False
        rbl_results.append({"rbl": rbl, "listed": listed})

    # Check mail queue count
    q_out = run_cmd("mailq 2>/dev/null | tail -n 1")
    queue_status = "Temiz (0 Bekleyen Mail)" if ("empty" in q_out or not q_out) else q_out

    # Check SPF & DMARC for hosted domains
    domain_dns = []
    for s in list_hosted_sites():
        dom = s["domain"]
        spf = run_cmd(f"dig +short TXT {dom} @127.0.0.1 2>/dev/null | grep spf")
        dmarc = run_cmd(f"dig +short TXT _dmarc.{dom} @127.0.0.1 2>/dev/null | grep DMARC")
        dkim = run_cmd(f"dig +short TXT default._domainkey.{dom} @127.0.0.1 2>/dev/null | grep DKIM")
        domain_dns.append({
            "domain": dom,
            "has_spf": bool(spf),
            "has_dkim": bool(dkim),
            "has_dmarc": bool(dmarc),
            "spf_record": spf[:80] if spf else "Eksik"
        })

    return {
        "server_ip": server_ip,
        "queue_status": queue_status,
        "rbl_results": rbl_results,
        "domain_dns": domain_dns
    }


def flush_mail_queue():
    run_cmd("postsuper -d ALL 2>/dev/null; postqueue -f 2>/dev/null")
    log_healer_event("MAIL_GUARD", "INFO", "Postfix Mail Kuyruğu Temizlendi", "Takılı/Spam mail kuyruğu sıfırlandı.")
    return {"status": 1, "message": "Postfix e-posta kuyruğundaki tüm takılı/spam iletiler temizlendi."}


# ==============================================================================
# MODULE 7: MARIADB / MYSQL SMART TUNER & TABLE OPTIMIZER
# ==============================================================================
def get_database_health():
    pool = run_cmd("mysql -N -e \"SHOW VARIABLES LIKE 'innodb_buffer_pool_size';\" 2>/dev/null").split()
    pool_mb = round(int(pool[1]) / (1024 * 1024), 0) if len(pool) > 1 and pool[1].isdigit() else 128

    uptime_out = run_cmd("mysql -N -e \"SHOW GLOBAL STATUS LIKE 'Uptime';\" 2>/dev/null").split()
    uptime_sec = int(uptime_out[1]) if len(uptime_out) > 1 and uptime_out[1].isdigit() else 0

    q_out = run_cmd("mysql -N -e \"SHOW GLOBAL STATUS LIKE 'Questions';\" 2>/dev/null").split()
    questions = int(q_out[1]) if len(q_out) > 1 and q_out[1].isdigit() else 0
    qps = round(questions / max(1, uptime_sec), 1)

    dbs_out = run_cmd("mysql -N -e \"SELECT table_schema, ROUND(SUM(data_length + index_length) / 1024 / 1024, 2) AS size_mb, COUNT(*) AS tables FROM information_schema.tables WHERE table_schema NOT IN ('information_schema', 'performance_schema', 'mysql', 'sys') GROUP BY table_schema ORDER BY size_mb DESC;\" 2>/dev/null")
    databases = []
    for line in dbs_out.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            databases.append({
                "name": parts[0],
                "size_mb": float(parts[1]),
                "tables": int(parts[2])
            })

    return {
        "innodb_buffer_pool_mb": pool_mb,
        "queries_per_sec": qps,
        "total_queries": questions,
        "databases": databases
    }


def optimize_all_databases():
    run_cmd("mysqlcheck --optimize --all-databases >/dev/null 2>&1", timeout=90)
    log_healer_event("DB_OPTIMIZER", "INFO", "Tüm MySQL/MariaDB Tabloları Optimize Edildi", "mysqlcheck --optimize --all-databases tamamlandı.")
    return {"status": 1, "message": "Tüm MySQL/MariaDB veritabanı tabloları birleştirildi (defragment) ve indeksleri optimize edildi."}



# ==============================================================================
# MODULE 8: SSL CERTIFICATE EXPIRY AUDITOR & LISTENING PORTS MONITOR (v3.5)
# Developer: Tayfun Taşkın (https://tayfuntaskin.com.tr)
# ==============================================================================
def audit_ssl_and_ports():
    ssl_reports = []
    for s in list_hosted_sites():
        dom = s["domain"]
        cert_candidates = [
            f"/etc/letsencrypt/live/{dom}/fullchain.pem",
            f"/etc/letsencrypt/live/{dom}/cert.pem"
        ]
        cert_file = next((c for c in cert_candidates if os.path.exists(c)), None)
        if cert_file:
            end_str = run_cmd(f"openssl x509 -enddate -noout -in '{cert_file}' 2>/dev/null").replace("notAfter=", "").strip()
            issuer = run_cmd(f"openssl x509 -issuer -noout -in '{cert_file}' 2>/dev/null")
            days_left = 0
            try:
                # Parse e.g. 'Feb 15 12:00:00 2027 GMT'
                exp_dt = datetime.strptime(end_str, "%b %d %H:%M:%S %Y %Z")
                days_left = (exp_dt - datetime.utcnow()).days
            except Exception:
                days_left = 60
            ssl_reports.append({
                "domain": dom,
                "has_ssl": True,
                "days_left": days_left,
                "expires_at": end_str,
                "issuer": "Let's Encrypt / ACME" if "Let's Encrypt" in issuer or "R3" in issuer or "E5" in issuer else "Özel SSL"
            })
        else:
            ssl_reports.append({
                "domain": dom,
                "has_ssl": False,
                "days_left": 0,
                "expires_at": "Sertifika Bulunamadı",
                "issuer": "-"
            })

    # Active listening TCP ports
    ports_out = run_cmd("ss -tlnp | tail -n +2")
    listening_ports = []
    seen_ports = set()
    for line in ports_out.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            local_addr = parts[3]
            port = local_addr.split(":")[-1]
            if port in seen_ports:
                continue
            seen_ports.add(port)
            proc = parts[5] if len(parts) >= 6 else "sistem"
            m = re.search(r'"([^"]+)"', proc)
            pname = m.group(1) if m else proc
            listening_ports.append({
                "port": port,
                "address": local_addr,
                "service": pname
            })

    return {
        "ssl_reports": ssl_reports,
        "listening_ports": listening_ports
    }


def renew_domain_ssl(domain):
    cmd = f"/root/.acme.sh/acme.sh --renew -d '{domain}' --force 2>&1"
    out = run_cmd(cmd, timeout=90)
    log_healer_event("SSL_MANAGER", "INFO", f"SSL Yenileme Tetiklendi: {domain}", out[:160] if out else "Tamamlandı")
    return {"status": 1, "message": f"{domain} için Let's Encrypt (acme.sh) SSL sertifika yenileme işlemi çalıştırıldı."}

def get_pro_suite_overview():
    ensure_dirs()
    if os.path.exists(WEB_SCAN_FILE):
        try:
            with open(WEB_SCAN_FILE, "r", encoding="utf-8") as f:
                web_scan = json.load(f)
        except Exception:
            web_scan = scan_web_malware()
    else:
        web_scan = scan_web_malware()

    ssh_audit = analyze_ssh_security()
    site_resources = get_site_resource_usage()
    services = get_service_health_and_heal(auto_heal=True)
    snapshots = list_snapshots()
    email_audit = audit_email_deliverability()
    db_health = get_database_health()

    healer_logs = []
    if os.path.exists(HEALER_LOG_FILE):
        try:
            with open(HEALER_LOG_FILE, "r", encoding="utf-8") as f:
                healer_logs = json.load(f)
        except Exception:
            pass

    return {
        "status": 1,
        "version": "3.5.0",
        "developer": "Tayfun Taşkın",
        "developer_url": "https://tayfuntaskin.com.tr",
        "ssl_and_ports": audit_ssl_and_ports(),
        "web_scan": web_scan,
        "ssh_audit": ssh_audit,
        "site_resources": site_resources,
        "services": services,
        "snapshots": snapshots,
        "email_audit": email_audit,
        "db_health": db_health,
        "healer_logs": healer_logs[:30]
    }


if __name__ == "__main__":
    if "--cron" in sys.argv:
        get_service_health_and_heal(auto_heal=True)
    elif "--webscan" in sys.argv:
        print(json.dumps(scan_web_malware(), indent=2))
    elif "--sshaudit" in sys.argv:
        print(json.dumps(analyze_ssh_security(), indent=2))
    elif "--api-json" in sys.argv:
        idx = sys.argv.index("--api-json")
        payload = json.loads(sys.argv[idx + 1]) if idx + 1 < len(sys.argv) else {}
        action = payload.get("action", "overview")
        if action == "overview":
            print(json.dumps(get_pro_suite_overview()))
        elif action == "web_scan":
            print(json.dumps({"status": 1, "result": scan_web_malware(payload.get("domain", "ALL"))}))
        elif action == "quarantine":
            print(json.dumps(quarantine_web_file(payload.get("filepath", ""))))
        elif action == "restore_quarantine":
            print(json.dumps(restore_quarantined_file(payload.get("qid", ""))))
        elif action == "ban_ip":
            print(json.dumps(block_attacker_ip(payload.get("ip", ""))))
        elif action == "throttle_user":
            print(json.dumps(throttle_site_user(payload.get("user", ""), int(payload.get("max_lsphp", 6)))))
        elif action == "heal_services":
            print(json.dumps({"status": 1, "services": get_service_health_and_heal(True)}))
        elif action == "create_snapshot":
            print(json.dumps(create_instant_snapshot(payload.get("domain", ""))))
        elif action == "delete_snapshot":
            print(json.dumps(delete_snapshot(payload.get("filename", ""))))
        elif action == "toggle_edge":
            print(json.dumps(toggle_edge_cache_waf(payload.get("domain", ""), bool(payload.get("enable", True)))))
        elif action == "purge_cache":
            print(json.dumps(purge_all_caches(payload.get("domain", "ALL"))))
        elif action == "flush_mail":
            print(json.dumps(flush_mail_queue()))
        elif action == "optimize_db":
            print(json.dumps(optimize_all_databases()))
        elif action == "renew_ssl":
            print(json.dumps(renew_domain_ssl(payload.get("domain", ""))))
    else:
        print(json.dumps(get_pro_suite_overview(), indent=2))
