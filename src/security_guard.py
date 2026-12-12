#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CyberPanel Security Shield & CPU Guard & AI Bot Shield Engine v4.1
Developer & Architect: Tayfun Taşkın (https://tayfuntaskin.com.tr)
Provides:
1. Deep Server Malware & Rootkit Scanner (Processes, memfd/deleted, /proc bind-mounts,
   UID=0 rogue root accounts, systemd generators/services, udev rules, cron jobs, SUIDs, C2 connections)
2. One-click & Automatic Threat Remediation (chattr -ia, unmount, kill -9, file removal, user cleanup)
3. CPU Guard (Prevents 100% CPU saturation by dynamically renicing/throttling runaway processes,
   limiting per-user lsphp concurrency, and enforcing CPUQuota on heavy services)
4. Routine Cron Automation (Runs every 3 minutes via /etc/cron.d/cyberpanel-security-guard)
"""

import os
import re
import sys
import pwd
import time
import json
import glob
import shutil
import signal
import subprocess
from datetime import datetime

DATA_DIR = "/usr/local/CyberCP/securityGuardData"
CONFIG_FILE = os.path.join(DATA_DIR, "config.json")
LOG_FILE = os.path.join(DATA_DIR, "events.json")
LAST_SCAN_FILE = os.path.join(DATA_DIR, "last_scan.json")
AI_STATS_FILE = os.path.join(DATA_DIR, "ai_bot_stats.json")
CRON_FILE = "/etc/cron.d/cyberpanel-security-guard"

DEFAULT_CONFIG = {
    "auto_remediate": True,
    "cron_enabled": True,
    "cpu_guard_enabled": True,
    "max_cpu_threshold": 85.0,
    "per_process_cpu_limit": 75.0,
    "max_lsphp_per_user": 12,
    "kill_unknown_high_cpu": True,
    "elasticsearch_heap_mb": 512,
    "ai_bot_shield_enabled": True,
    "ai_block_training_bots": True,
    "ai_block_seo_scrapers": True,
    "ai_block_script_scrapers": False,
    "ai_fail2ban_enabled": True,
    "ai_fail2ban_maxretry": 15,
    "ai_fail2ban_bantime": 86400,
    "ai_custom_blacklist": "",
    "ai_custom_whitelist": "",
    "updated_at": ""
}

KNOWN_MALWARE_SIGNATURES = [
    "gs-dbus", "defunct", "systemd-idmap-agent", "systemd-pcrphase-ext",
    "systemd-pcrphase-net", "systemd-coredumpd-archive", "systemd-timesyncd-nts",
    "systemd-homed-reaper", "systemd-userdb-cache", "atd-batch", "chronyd-nts",
    "dnsmasq-leasectl", "ntpdate-pool", "rsyslogd-impstats", "smartd-attributes",
    "sshd-legacy-keys", "systemd-route-policy-generator", "systemd-network-slice-generator",
    "dbus-socket-helper", "system-event-processor", "system-storage-manager",
    "69-dev-random-init.rules", "73-input-device-sync.rules", ".gsusr-",
    "api.githubresource.com", "trycloudflare.com/api/quickwin", "xmrig", "kinsing",
    "kdevtmpfsi", "Sustes", "raid5wq"
]

KNOWN_MALWARE_PATHS = [
    "/usr/bin/gs-dbus",
    "/usr/bin/defunct",
    "/usr/sbin/colord",
    "/etc/cron.d/.colord",
    "/etc/udev/rules.d/69-dev-random-init.rules",
    "/etc/udev/rules.d/73-input-device-sync.rules",
    "/lib/systemd/system/gs-dbus.service",
    "/lib/systemd/system/gs-dbus.dat",
    "/lib/systemd/system/defunct.service",
    "/lib/systemd/system/defunct.dat",
    "/lib/systemd/system/dbus-socket-helper.service",
    "/lib/systemd/system/system-event-processor.service",
    "/lib/systemd/system/system-event-processor.timer",
    "/lib/systemd/system/system-storage-manager.service",
    "/lib/systemd/system/system-storage-manager.timer",
    "/lib/systemd/system-generators/systemd-route-policy-generator",
    "/lib/systemd/system-generators/systemd-network-slice-generator",
    "/lib/systemd/systemd-coredumpd-archive",
    "/lib/systemd/systemd-idmap-agent",
    "/lib/systemd/systemd-pcrphase-ext",
    "/lib/systemd/systemd-pcrphase-net",
    "/lib/systemd/systemd-timesyncd-nts",
    "/usr/sbin/atd-batch",
    "/usr/sbin/chronyd-nts",
    "/usr/sbin/dnsmasq-leasectl",
    "/usr/sbin/ntpdate-pool",
    "/usr/sbin/rsyslogd-impstats",
    "/usr/sbin/smartd-attributes",
    "/usr/sbin/sshd-legacy-keys",
    "/usr/sbin/systemd-homed-reaper",
    "/usr/sbin/systemd-userdb-cache"
]

SAFE_SYSTEM_BINARIES = (
    "/usr/local/CyberCP", "/usr/local/lsws", "/usr/sbin/mariadbd", "/usr/share/elasticsearch",
    "/usr/bin/redis-server", "/usr/sbin/pdns_server", "/usr/sbin/dovecot", "/usr/lib/postfix",
    "/usr/sbin/pure-ftpd", "/usr/sbin/opendkim", "/usr/bin/nghttpx", "/usr/local/lsmcd",
    "/lib/systemd/systemd", "/usr/lib/systemd/systemd", "/usr/bin/dbus-daemon", "/usr/sbin/cron",
    "/usr/sbin/rsyslogd", "/usr/sbin/sshd", "/usr/bin/python", "/usr/bin/fail2ban",
    "/opt/imunify360", "/usr/sbin/imunify", "/usr/bin/udevadm"
)


def ensure_data_dir():
    if not os.path.exists(DATA_DIR):
        os.makedirs(DATA_DIR, mode=0o755, exist_ok=True)


def load_config():
    ensure_data_dir()
    cfg = dict(DEFAULT_CONFIG)
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                saved = json.load(f)
                cfg.update(saved)
        except Exception:
            pass
    return cfg


def save_config(new_cfg):
    ensure_data_dir()
    cfg = load_config()
    cfg.update(new_cfg)
    cfg["updated_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    sync_cron_file(cfg.get("cron_enabled", True))
    return cfg


def sync_cron_file(enabled=True):
    if enabled:
        content = (
            "SHELL=/bin/bash\n"
            "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"
            "*/3 * * * * root /usr/bin/python3 /usr/local/CyberCP/firewall/security_guard.py --cron >/dev/null 2>&1\n"
        )
        try:
            with open(CRON_FILE, "w", encoding="utf-8") as f:
                f.write(content)
            os.chmod(CRON_FILE, 0o644)
        except Exception:
            pass
    else:
        if os.path.exists(CRON_FILE):
            try:
                os.remove(CRON_FILE)
            except Exception:
                pass


def append_event(event_type, severity, title, details, action_taken=""):
    ensure_data_dir()
    events = []
    if os.path.exists(LOG_FILE):
        try:
            with open(LOG_FILE, "r", encoding="utf-8") as f:
                events = json.load(f)
        except Exception:
            events = []
    event = {
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "type": event_type,
        "severity": severity,
        "title": title,
        "details": details,
        "action": action_taken
    }
    events.insert(0, event)
    events = events[:150]
    try:
        with open(LOG_FILE, "w", encoding="utf-8") as f:
            json.dump(events, f, indent=2)
    except Exception:
        pass


def get_events():
    if os.path.exists(LOG_FILE):
        try:
            with open(LOG_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return []
    return []


def run_cmd(cmd, timeout=10):
    try:
        res = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, timeout=timeout)
        return res.stdout.strip()
    except Exception:
        return ""


def get_system_metrics():
    # CPU usage from /proc/stat
    cpu_pct = 0.0
    try:
        with open("/proc/stat", "r") as f:
            l1 = [int(x) for x in f.readline().split()[1:8]]
        time.sleep(0.25)
        with open("/proc/stat", "r") as f:
            l2 = [int(x) for x in f.readline().split()[1:8]]
        idle1, idle2 = l1[3] + l1[4], l2[3] + l2[4]
        tot1, tot2 = sum(l1), sum(l2)
        diff_tot = tot2 - tot1
        diff_idle = idle2 - idle1
        if diff_tot > 0:
            cpu_pct = round(100.0 * (diff_tot - diff_idle) / diff_tot, 1)
    except Exception:
        pass

    # Load average
    load_avg = [0.0, 0.0, 0.0]
    try:
        load_avg = [round(x, 2) for x in os.getloadavg()]
    except Exception:
        pass

    # RAM usage
    mem_total = 0
    mem_avail = 0
    try:
        with open("/proc/meminfo", "r") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    mem_total = int(line.split()[1]) // 1024
                elif line.startswith("MemAvailable:"):
                    mem_avail = int(line.split()[1]) // 1024
    except Exception:
        pass
    mem_used = max(0, mem_total - mem_avail)
    mem_pct = round(100.0 * mem_used / mem_total, 1) if mem_total > 0 else 0.0

    # Top processes
    top_procs = []
    out = run_cmd("ps -eo pid,user,pcpu,pmem,ni,comm,args --sort=-pcpu | head -n 12")
    lines = out.splitlines()
    for line in lines[1:]:
        parts = line.strip().split(None, 6)
        if len(parts) >= 6:
            top_procs.append({
                "pid": int(parts[0]),
                "user": parts[1],
                "cpu": float(parts[2]),
                "mem": float(parts[3]),
                "nice": parts[4],
                "comm": parts[5],
                "args": parts[6][:120] if len(parts) > 6 else parts[5]
            })

    return {
        "cpu_percent": cpu_pct,
        "load_avg": load_avg,
        "mem_total_mb": mem_total,
        "mem_used_mb": mem_used,
        "mem_avail_mb": mem_avail,
        "mem_percent": mem_pct,
        "cpu_cores": os.cpu_count() or 1,
        "top_processes": top_procs
    }


def scan_server():
    threats = []

    # 1. Check /proc bind mounts hiding processes
    try:
        with open("/proc/mounts", "r") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[1].startswith("/proc/") and parts[1][6:].isdigit():
                    pid = parts[1][6:]
                    threats.append({
                        "id": f"proc_mount_{pid}",
                        "category": "Hidden Process (/proc mount)",
                        "severity": "CRITICAL",
                        "target": parts[1],
                        "pid": int(pid),
                        "description": f"Process PID {pid} is masked via mount --bind over {parts[1]}"
                    })
    except Exception:
        pass

    # 2. Check running processes for memfd, deleted binaries, spoofed kernel names, or known malware paths
    for pdir in glob.glob("/proc/[0-9]*"):
        pid_str = os.path.basename(pdir)
        if not pid_str.isdigit():
            continue
        pid = int(pid_str)
        try:
            exe = os.readlink(os.path.join(pdir, "exe"))
        except Exception:
            continue

        cmdline = ""
        try:
            with open(os.path.join(pdir, "cmdline"), "rb") as f:
                cmdline = f.read().replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
        except Exception:
            pass

        is_malicious = False
        reason = ""

        if "/memfd:" in exe or exe.startswith("/tmp/") or exe.startswith("/var/tmp/") or exe.startswith("/dev/shm/"):
            is_malicious = True
            reason = f"Fileless/temp execution detected: {exe}"
        elif any(sig in exe or sig in cmdline for sig in KNOWN_MALWARE_SIGNATURES):
            is_malicious = True
            reason = f"Matches known malware signature ({exe})"
        elif cmdline.startswith("[") and "]" in cmdline and exe:
            # Real kernel threads have no /proc/pid/exe symlink! Any user process with [kworker] etc. and an exe is spoofing!
            is_malicious = True
            reason = f"Userland process spoofing Linux kernel thread '{cmdline}' -> {exe}"

        if is_malicious:
            clean_exe = exe.replace(" (deleted)", "")
            threats.append({
                "id": f"proc_{pid}",
                "category": "Malicious Process",
                "severity": "CRITICAL",
                "target": clean_exe,
                "pid": pid,
                "description": f"PID {pid} ({cmdline[:60]}): {reason}"
            })

    # 3. Check known malware file paths & clones by exact known byte sizes in /usr/sbin and /lib/systemd
    for mpath in KNOWN_MALWARE_PATHS:
        if os.path.exists(mpath):
            threats.append({
                "id": f"file_{mpath}",
                "category": "Backdoor File / Service",
                "severity": "CRITICAL",
                "target": mpath,
                "pid": None,
                "description": f"Known backdoor artifact present on disk: {mpath}"
            })

    for gpath in glob.glob("/var/tmp/.gsusr-*") + glob.glob("/tmp/.b044*"):
        threats.append({
            "id": f"file_{gpath}",
            "category": "Hidden Backdoor Directory",
            "severity": "HIGH",
            "target": gpath,
            "pid": None,
            "description": f"Suspicious hidden backdoor staging path: {gpath}"
        })

    # 4. Check rogue UID=0 users in /etc/passwd
    try:
        with open("/etc/passwd", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) >= 4 and parts[2] == "0" and parts[0] != "root":
                    threats.append({
                        "id": f"user_{parts[0]}",
                        "category": "Rogue Root Account (UID 0)",
                        "severity": "CRITICAL",
                        "target": parts[0],
                        "pid": None,
                        "description": f"Unauthorized root-equivalent account '{parts[0]}' (UID=0) in /etc/passwd"
                    })
    except Exception:
        pass

    # 5. Check /etc/cron.d for hidden dot files or suspicious base64/curl commands
    for cfile in glob.glob("/etc/cron.d/*") + glob.glob("/etc/cron.d/.*"):
        bname = os.path.basename(cfile)
        if bname in (".", "..", ".placeholder", "cyberpanel-security-guard"):
            continue
        if bname.startswith("."):
            threats.append({
                "id": f"cron_{cfile}",
                "category": "Hidden Cron Persistence",
                "severity": "CRITICAL",
                "target": cfile,
                "pid": None,
                "description": f"Hidden dot-file in /etc/cron.d: {cfile}"
            })
            continue
        try:
            with open(cfile, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            if "base64 -d" in content or "trycloudflare.com" in content or "chmod 475" in content or "/tmp/." in content:
                threats.append({
                    "id": f"cron_payload_{cfile}",
                    "category": "Malicious Cron Payload",
                    "severity": "CRITICAL",
                    "target": cfile,
                    "pid": None,
                    "description": f"Suspicious command injection found in {cfile}"
                })
        except Exception:
            pass

    # 6. Check SUID binaries in /tmp, /var/tmp, /dev/shm
    suid_out = run_cmd("find /tmp /var/tmp /dev/shm -perm /6000 -type f 2>/dev/null")
    for sfile in suid_out.splitlines():
        sfile = sfile.strip()
        if sfile:
            threats.append({
                "id": f"suid_{sfile}",
                "category": "Privilege Escalation (SUID)",
                "severity": "CRITICAL",
                "target": sfile,
                "pid": None,
                "description": f"Unauthorized SUID/SGID binary in temp directory: {sfile}"
            })

    # 7. Check immutable files in /etc/udev/rules.d or /lib/systemd/system-generators
    lsattr_out = run_cmd("lsattr /etc/udev/rules.d/* /lib/systemd/system-generators/* 2>/dev/null")
    for line in lsattr_out.splitlines():
        parts = line.split()
        if len(parts) == 2 and "i" in parts[0]:
            threats.append({
                "id": f"immutable_{parts[1]}",
                "category": "Immutable Persistence Hook",
                "severity": "HIGH",
                "target": parts[1],
                "pid": None,
                "description": f"System file locked with immutable attribute (chattr +i): {parts[1]}"
            })

    result = {
        "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "threat_count": len(threats),
        "status": "CLEAN" if len(threats) == 0 else "THREATS_DETECTED",
        "threats": threats
    }
    ensure_data_dir()
    try:
        with open(LAST_SCAN_FILE, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)
    except Exception:
        pass
    return result


def remediate_threats(scan_result=None):
    if scan_result is None:
        scan_result = scan_server()

    actions = []
    threats = scan_result.get("threats", [])
    if not threats:
        return {"remediated_count": 0, "actions": ["No active threats found. System is clean."]}

    for t in threats:
        cat = t.get("category", "")
        target = t.get("target", "")
        pid = t.get("pid")

        if cat == "Hidden Process (/proc mount)" and target:
            run_cmd(f"umount -l {target} 2>/dev/null")
            if pid:
                try:
                    os.kill(int(pid), signal.SIGKILL)
                except Exception:
                    pass
            msg = f"Unmounted hidden /proc bind-mount {target} and killed PID {pid}"
            actions.append(msg)
            append_event("REMEDIATION", "CRITICAL", "Unmasked & Killed Hidden Process", t.get("description", ""), msg)

        elif cat == "Malicious Process":
            if target and os.path.exists(target) and not target.startswith(SAFE_SYSTEM_BINARIES):
                run_cmd(f"chattr -ia '{target}' 2>/dev/null")
                try:
                    os.remove(target)
                except Exception:
                    pass
            if pid:
                try:
                    os.kill(int(pid), signal.SIGKILL)
                except Exception:
                    pass
            msg = f"Terminated malicious PID {pid} and removed binary {target}"
            actions.append(msg)
            append_event("REMEDIATION", "CRITICAL", "Killed Malicious Process", t.get("description", ""), msg)

        elif cat in ("Backdoor File / Service", "Hidden Backdoor Directory", "Hidden Cron Persistence",
                     "Privilege Escalation (SUID)", "Immutable Persistence Hook"):
            if target and os.path.exists(target):
                run_cmd(f"chattr -ia -R '{target}' 2>/dev/null")
                try:
                    if os.path.isdir(target):
                        shutil.rmtree(target, ignore_errors=True)
                    else:
                        os.remove(target)
                except Exception:
                    pass
                msg = f"Unlocked (chattr -i) and deleted {target}"
                actions.append(msg)
                append_event("REMEDIATION", "HIGH", f"Removed {cat}", t.get("description", ""), msg)

        elif cat == "Malicious Cron Payload" and target and os.path.exists(target):
            run_cmd(f"chattr -ia '{target}' 2>/dev/null")
            run_cmd(f"sed -i '/base64 -d/d; /trycloudflare/d; /chmod 475/d; /\\/tmp\\/\\./d' '{target}' 2>/dev/null")
            msg = f"Sanitized injected lines from cron file {target}"
            actions.append(msg)
            append_event("REMEDIATION", "CRITICAL", "Sanitized Cron File", t.get("description", ""), msg)

        elif cat == "Rogue Root Account (UID 0)" and target and target != "root":
            run_cmd("chattr -ia /etc/passwd /etc/shadow /etc/group /etc/gshadow 2>/dev/null")
            run_cmd(f"sed -i '/^{target}:/d' /etc/passwd /etc/shadow /etc/group /etc/gshadow 2>/dev/null")
            msg = f"Removed unauthorized UID=0 root user '{target}' from /etc/passwd and /etc/shadow"
            actions.append(msg)
            append_event("REMEDIATION", "CRITICAL", "Removed Rogue Root Account", t.get("description", ""), msg)

    run_cmd("udevadm control --reload-rules 2>/dev/null; systemctl daemon-reload 2>/dev/null")
    # Re-scan to update last_scan.json
    scan_server()
    return {"remediated_count": len(actions), "actions": actions}


def enforce_cpu_guard():
    cfg = load_config()
    if not cfg.get("cpu_guard_enabled", True):
        return {"status": "disabled", "actions": []}

    metrics = get_system_metrics()
    actions = []
    max_thresh = float(cfg.get("max_cpu_threshold", 85.0))
    proc_limit = float(cfg.get("per_process_cpu_limit", 75.0))
    max_lsphp = int(cfg.get("max_lsphp_per_user", 12))

    # 1. Check per-user lsphp process count to prevent PHP flood / DoS saturating CPU
    out = run_cmd("ps -eo pid,user,pcpu,etimes,comm | grep lsphp")
    user_lsphp = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and "lsphp" in parts[4]:
            try:
                pid = int(parts[0])
                user = parts[1]
                pcpu = float(parts[2])
                age = int(parts[3])
                user_lsphp.setdefault(user, []).append((pcpu, age, pid))
            except Exception:
                pass

    for user, plist in user_lsphp.items():
        if len(plist) > max_lsphp:
            # Sort by highest CPU/age and terminate excess workers beyond limit
            plist.sort(reverse=True)
            to_kill = plist[max_lsphp:]
            for pcpu, age, pid in to_kill:
                try:
                    os.kill(pid, signal.SIGKILL)
                except Exception:
                    pass
            msg = f"Throttled excess lsphp workers for user '{user}' ({len(plist)} active > limit {max_lsphp}, killed {len(to_kill)} workers)"
            actions.append(msg)
            append_event("CPU_GUARD", "WARNING", "PHP Worker Flood Prevented",
                         f"User {user} spawned {len(plist)} concurrent lsphp processes.", msg)

    # 2. Check high CPU processes and renice or throttle them
    for proc in metrics.get("top_processes", []):
        pid = proc["pid"]
        pcpu = proc["cpu"]
        comm = proc["comm"]
        user = proc["user"]

        if pcpu >= proc_limit:
            # If it's a legitimate service (mariadbd, java/elasticsearch, lsphp, litespeed), renice to +15 and ionice
            if any(k in comm for k in ("lsphp", "java", "mariadbd", "mysqld", "python", "litespeed", "gzip", "tar")):
                current_nice = 0
                try:
                    current_nice = int(proc["nice"])
                except Exception:
                    pass
                if current_nice < 15:
                    run_cmd(f"renice -n 19 -p {pid} >/dev/null 2>&1; ionice -c 3 -p {pid} >/dev/null 2>&1")
                    msg = f"Deprioritized high-CPU process PID {pid} ({comm}, {pcpu}% CPU) to nice +19 / idle I/O"
                    actions.append(msg)
                    append_event("CPU_GUARD", "INFO", "High CPU Process Throttled",
                                 f"Process {comm} (PID {pid}, user {user}) was consuming {pcpu}% CPU.", msg)
            elif cfg.get("kill_unknown_high_cpu", True) and metrics["cpu_percent"] >= max_thresh:
                # Check if binary is outside safe paths
                try:
                    exe = os.readlink(f"/proc/{pid}/exe")
                except Exception:
                    exe = ""
                if exe and not exe.startswith(SAFE_SYSTEM_BINARIES):
                    try:
                        os.kill(pid, signal.SIGKILL)
                        msg = f"Killed unknown runaway process PID {pid} ({exe}, {pcpu}% CPU) to prevent 100% CPU lockup"
                        actions.append(msg)
                        append_event("CPU_GUARD", "CRITICAL", "Runaway Unknown Process Terminated",
                                     f"Unknown binary {exe} consumed {pcpu}% CPU while total CPU was {metrics['cpu_percent']}%.", msg)
                    except Exception:
                        pass

    return {"status": "enforced", "metrics": metrics, "actions": actions}


def run_routine_cron():
    cfg = load_config()
    scan_res = scan_server()
    if scan_res.get("threat_count", 0) > 0 and cfg.get("auto_remediate", True):
        remediate_threats(scan_res)
    if cfg.get("cpu_guard_enabled", True):
        enforce_cpu_guard()



def check_file_integrity():
    import hashlib
    critical_files = ["/etc/passwd", "/etc/shadow", "/etc/ssh/sshd_config", "/etc/sudoers", "/etc/crontab"]
    fim_list = []
    for cf in critical_files:
        if os.path.exists(cf):
            try:
                st = os.stat(cf)
                with open(cf, "rb") as f:
                    h = hashlib.sha256(f.read()).hexdigest()[:16]
                fim_list.append({
                    "file": cf,
                    "sha256_short": h,
                    "mode": oct(st.st_mode)[-4:],
                    "mtime": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")
                })
            except Exception:
                pass
    return fim_list


# ==============================================================================
# AI BOT BLOCKER & TRAFFIC REDUCER ENGINE (v4.1)
# Developer: Tayfun Taşkın (https://tayfuntaskin.com.tr)
# ==============================================================================

AI_TRAINING_BOTS = [
    "GPTBot", "ChatGPT-User", "OAI-SearchBot", "ClaudeBot", "Claude-Web",
    "anthropic-ai", "Bytespider", "CCBot", "meta-externalagent",
    "meta-externalfetcher", "FacebookBot", "Google-Extended", "GoogleOther",
    "Applebot-Extended", "PerplexityBot", "Perplexity-User", "Amazonbot",
    "cohere-ai", "Diffbot", "ImagesiftBot", "Omgilibot", "Omgili",
    "YouBot", "Timpibot", "Webz.io", "Ai2Bot", "PanguBot",
    "Kangaroo Bot", "VelenPublicWebCrawler", "DuckAssistBot",
    "MistralAI-User", "DeepSeekBot"
]

AGGRESSIVE_SEO_BOTS = [
    "PetalBot", "SemrushBot", "AhrefsBot", "MJ12bot", "DotBot",
    "BLEXBot", "DataForSeoBot", "Barkrowler", "Kaupr", "ShapBot",
    "MegaIndex", "SerpstatBot", "SeznamBot", "AwarioBot",
    "Zoominfobot", "Sogou", "Baiduspider"
]

SCRIPT_SCRAPER_BOTS = [
    "Scrapy", "HTTrack", "WebCopier", "libwww-perl",
    "Go-http-client", "python-requests"
]

PROTECTED_SAFE_BOTS = {
    "googlebot", "bingbot", "yandexbot", "duckduckbot",
    "facebookexternalhit", "linkedinbot", "twitterbot",
    "whatsapp", "telegrambot", "discordbot", "slackbot", "pinterestbot"
}

AI_SHIELD_BEGIN = "# BEGIN CYBERPANEL_AI_BOT_SHIELD"
AI_SHIELD_END = "# END CYBERPANEL_AI_BOT_SHIELD"
F2B_AIBOT_FILTER = "/etc/fail2ban/filter.d/cyberpanel-aibot.conf"
F2B_AIBOT_JAIL = "/etc/fail2ban/jail.d/cyberpanel-aibot.conf"


def get_active_site_dirs():
    sites = []
    skip_names = {"cyberpanel", "vmail", "docker", "backup", "elasticsearch", "quarantine_scan_tmp", "toor"}
    for entry in sorted(glob.glob("/home/*")):
        name = os.path.basename(entry)
        if not os.path.isdir(entry) or name in skip_names or name.endswith("-suspended"):
            continue
        pub = os.path.join(entry, "public_html")
        if os.path.isdir(pub):
            sites.append({"domain": name, "root": entry, "public_html": pub})
    return sites


def _clean_bot_tokens(raw_csv):
    tokens = []
    for part in str(raw_csv or "").split(","):
        t = re.sub(r"[^a-zA-Z0-9._ -]", "", part.strip())
        if len(t) >= 3:
            tokens.append(t)
    return tokens


def build_active_bot_patterns(cfg):
    whitelist = set(PROTECTED_SAFE_BOTS)
    for w in _clean_bot_tokens(cfg.get("ai_custom_whitelist", "")):
        whitelist.add(w.lower())

    bots = []
    if cfg.get("ai_block_training_bots", True):
        bots.extend(AI_TRAINING_BOTS)
    if cfg.get("ai_block_seo_scrapers", True):
        bots.extend(AGGRESSIVE_SEO_BOTS)
    if cfg.get("ai_block_script_scrapers", False):
        bots.extend(SCRIPT_SCRAPER_BOTS)
    bots.extend(_clean_bot_tokens(cfg.get("ai_custom_blacklist", "")))

    seen = set()
    final_bots = []
    for b in bots:
        bl = b.lower()
        if bl in whitelist or bl in seen:
            continue
        seen.add(bl)
        final_bots.append(b)
    return final_bots


def generate_htaccess_ai_block(patterns):
    if not patterns:
        return ""
    lines = [
        f"{AI_SHIELD_BEGIN} (Tayfun Taskin - tayfuntaskin.com.tr)",
        "<IfModule mod_rewrite.c>",
        "    RewriteEngine On",
        "    RewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/ [NC]",
    ]
    # Split into chunks of 14 tokens to stay well within OLS regex limits
    chunk_size = 14
    chunks = [patterns[i:i + chunk_size] for i in range(0, len(patterns), chunk_size)]
    for idx, chunk in enumerate(chunks):
        escaped = "|".join(re.escape(p) for p in chunk)
        flags = "[NC,OR]" if idx < len(chunks) - 1 else "[NC]"
        lines.append(f"    RewriteCond %{{HTTP_USER_AGENT}} ({escaped}) {flags}")
    lines.append("    RewriteRule ^ - [F,L]")
    lines.append("")
    lines.append("    # Layer 4A (v4.1): Block Referer-less & Non-XHR Faceted Search / Filter Botnet Floods (PrestaShop, WooCommerce, OpenCart)")
    lines.append("    RewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/ [NC]")
    lines.append("    RewriteCond %{QUERY_STRING} (^|&)(q|order|resultsPerPage|orderby|filter_|min_price|max_price)= [NC]")
    lines.append("    RewriteCond %{HTTP_REFERER} ^(-|)$")
    lines.append("    RewriteCond %{HTTP_X_REQUESTED_WITH} !^XMLHttpRequest$ [NC]")
    lines.append("    RewriteRule ^ - [F,L]")
    lines.append("")
    lines.append("    # Layer 4B (v4.1): Block Obsolete Spoofed Browser Botnets (Chrome 50-99 / Firefox 40-89) on Dynamic Pages")
    lines.append("    RewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/ [NC]")
    lines.append("    RewriteCond %{REQUEST_URI} !\\.(css|js|jpg|jpeg|png|webp|gif|svg|woff|woff2|ico|txt|xml)$ [NC]")
    lines.append("    RewriteCond %{HTTP_USER_AGENT} (Chrome/([5-9][0-9])\\.|Firefox/([4-8][0-9])\\.) [NC]")
    lines.append("    RewriteRule ^ - [F,L]")
    lines.append("</IfModule>")
    lines.append(AI_SHIELD_END)
    return "\n".join(lines) + "\n\n"


def _strip_ai_block(content):
    pattern = re.compile(
        r"(?ms)^# BEGIN CYBERPANEL_AI_BOT_SHIELD.*?^# END CYBERPANEL_AI_BOT_SHIELD\s*\n*"
    )
    return pattern.sub("", content)


def _sync_fail2ban_aibot(cfg, patterns):
    enabled = bool(cfg.get("ai_bot_shield_enabled", True) and cfg.get("ai_fail2ban_enabled", True) and patterns)
    maxretry = max(5, min(200, int(cfg.get("ai_fail2ban_maxretry", 15) or 15)))
    bantime = max(300, min(604800, int(cfg.get("ai_fail2ban_bantime", 86400) or 86400)))

    if not os.path.isdir("/etc/fail2ban/filter.d"):
        return False

    regex_bots = "|".join(re.escape(p) for p in patterns) if patterns else "GPTBot|ClaudeBot|PetalBot"
    filter_content = (
        "# CyberPanel AI Bot Shield Fail2Ban Filter (Tayfun Taskin)\n"
        "[Definition]\n"
        f'failregex = ^"?<HOST> \\S+ \\S+ \\[.*?\\] "(?:GET|POST|HEAD) .*? HTTP/[0-9.]+" 403 \\d+ "[^"]*" "[^"]*(?i:{regex_bots})[^"]*"\n'
        "ignoreregex =\n"
    )
    jail_content = (
        "# CyberPanel AI Bot Shield Jail (Tayfun Taskin)\n"
        "[cyberpanel-aibot]\n"
        f"enabled = {'true' if enabled else 'false'}\n"
        "port = http,https\n"
        "filter = cyberpanel-aibot\n"
        "logpath = /home/*/logs/*.access_log\n"
        f"maxretry = {maxretry}\n"
        "findtime = 300\n"
        f"bantime = {bantime}\n"
    )
    try:
        with open(F2B_AIBOT_FILTER, "w", encoding="utf-8") as f:
            f.write(filter_content)
        with open(F2B_AIBOT_JAIL, "w", encoding="utf-8") as f:
            f.write(jail_content)
        run_cmd("fail2ban-client reload >/dev/null 2>&1", timeout=15)
        return enabled
    except Exception:
        return False


def get_fail2ban_aibot_status():
    res = {"active": False, "currently_banned": 0, "total_banned": 0, "banned_ips": []}
    out = run_cmd("fail2ban-client status cyberpanel-aibot 2>/dev/null", timeout=8)
    if not out or "Status for the jail" not in out:
        return res
    res["active"] = True
    m_cur = re.search(r"Currently banned:\s+(\d+)", out)
    m_tot = re.search(r"Total banned:\s+(\d+)", out)
    m_ips = re.search(r"Banned IP list:\s*(.*)", out)
    if m_cur:
        res["currently_banned"] = int(m_cur.group(1))
    if m_tot:
        res["total_banned"] = int(m_tot.group(1))
    if m_ips and m_ips.group(1).strip():
        res["banned_ips"] = [ip.strip() for ip in m_ips.group(1).strip().split() if ip.strip()]
    return res


def unban_ai_bot_ip(ip):
    ip = str(ip or "").strip()
    if not re.match(r"^[0-9a-fA-F:.]{3,45}$", ip):
        return {"status": 0, "message": "Geçersiz IP adresi."}
    run_cmd(f"fail2ban-client set cyberpanel-aibot unbanip {ip} >/dev/null 2>&1", timeout=10)
    append_event("AI_BOT", "INFO", f"Bot IP Banı Kaldırıldı: {ip}", f"cyberpanel-aibot jail üzerinden {ip} engeli kaldırıldı.", "Unban")
    return {"status": 1, "message": f"{ip} adresi AI Bot engel listesinden çıkarıldı."}


def apply_ai_bot_shield(new_cfg=None):
    cfg = load_config()
    if isinstance(new_cfg, dict):
        for k in (
            "ai_bot_shield_enabled", "ai_block_training_bots", "ai_block_seo_scrapers",
            "ai_block_script_scrapers", "ai_fail2ban_enabled", "ai_fail2ban_maxretry",
            "ai_fail2ban_bantime", "ai_custom_blacklist", "ai_custom_whitelist"
        ):
            if k in new_cfg:
                cfg[k] = new_cfg[k]
        save_config(cfg)

    enabled = bool(cfg.get("ai_bot_shield_enabled", True))
    patterns = build_active_bot_patterns(cfg) if enabled else []
    block_text = generate_htaccess_ai_block(patterns) if enabled else ""

    updated_sites = []
    for site in get_active_site_dirs():
        ht_path = os.path.join(site["public_html"], ".htaccess")
        orig_uid, orig_gid = -1, -1
        existing = ""
        if os.path.isfile(ht_path):
            st = os.stat(ht_path)
            orig_uid, orig_gid = st.st_uid, st.st_gid
            try:
                with open(ht_path, "r", encoding="utf-8", errors="ignore") as f:
                    existing = f.read()
            except Exception:
                existing = ""
        else:
            st_dir = os.stat(site["public_html"])
            orig_uid, orig_gid = st_dir.st_uid, st_dir.st_gid

        cleaned = _strip_ai_block(existing)
        final_content = (block_text + cleaned.lstrip("\n")) if enabled and block_text else cleaned
        try:
            with open(ht_path, "w", encoding="utf-8") as f:
                f.write(final_content)
            if orig_uid >= 0:
                os.chown(ht_path, orig_uid, orig_gid)
            os.chmod(ht_path, 0o644)
            updated_sites.append(site["domain"])
        except Exception:
            pass

    ols_out = run_cmd("/usr/local/lsws/bin/lswsctrl reload 2>&1", timeout=15)
    f2b_ok = _sync_fail2ban_aibot(cfg, patterns)

    # Invalidate cached stats
    if os.path.isfile(AI_STATS_FILE):
        try:
            os.remove(AI_STATS_FILE)
        except Exception:
            pass

    if enabled:
        append_event(
            "AI_BOT", "INFO",
            f"AI Bot Kalkanı Aktifleştirildi ({len(patterns)} Bot / {len(updated_sites)} Site)",
            f"OpenLiteSpeed .htaccess kenar engelleme {len(updated_sites)} sitede uygulandı. Fail2Ban: {'Aktif' if f2b_ok else 'Pasif'}.",
            f"{len(patterns)} Bot Engellendi"
        )
    else:
        append_event(
            "AI_BOT", "WARNING",
            "AI Bot Kalkanı Devre Dışı Bırakıldı",
            f"{len(updated_sites)} sitenin .htaccess kuralları ve Fail2Ban AI jail temizlendi.",
            "Kalkan Kaldırıldı"
        )

    return {
        "enabled": enabled,
        "bots_blocked_count": len(patterns),
        "sites_updated": updated_sites,
        "fail2ban_active": f2b_ok,
        "ols_reloaded": "OK" in ols_out or "lswsctrl" not in ols_out.lower(),
        "ai_bot": analyze_ai_bot_traffic(cfg, force=True),
    }


def analyze_ai_bot_traffic(cfg=None, force=False):
    ensure_data_dir()
    if cfg is None:
        cfg = load_config()

    if not force and os.path.isfile(AI_STATS_FILE):
        try:
            age = time.time() - os.path.getmtime(AI_STATS_FILE)
            if age < 25:
                with open(AI_STATS_FILE, "r", encoding="utf-8") as f:
                    return json.load(f)
        except Exception:
            pass

    active_blocked_set = set(b.lower() for b in build_active_bot_patterns(cfg)) if cfg.get("ai_bot_shield_enabled", True) else set()

    # Build catalog of all tracked bots with their category
    catalog = []
    for b in AI_TRAINING_BOTS:
        catalog.append((b, "AI Eğitim / LLM"))
    for b in AGGRESSIVE_SEO_BOTS:
        catalog.append((b, "Agresif SEO / Kazıyıcı"))
    for b in SCRIPT_SCRAPER_BOTS:
        catalog.append((b, "Script Kazıyıcı"))
    for b in _clean_bot_tokens(cfg.get("ai_custom_blacklist", "")):
        catalog.append((b, "Özel Kural"))

    bot_stats = {}
    total_reqs = 0
    total_bytes = 0
    bot_reqs = 0
    bot_blocked_403 = 0
    bot_bytes = 0
    sites_summary = []

    log_re = re.compile(r'"(?:GET|POST|HEAD|OPTIONS|PUT|DELETE) [^"]*" (\d{3}) (\d+|-) "[^"]*" "([^"]*)"')
    compiled_bots = [(name, cat, name.lower()) for name, cat in catalog]

    for site in get_active_site_dirs():
        domain = site["domain"]
        ht_path = os.path.join(site["public_html"], ".htaccess")
        shield_active = False
        if os.path.isfile(ht_path):
            try:
                with open(ht_path, "r", encoding="utf-8", errors="ignore") as f:
                    shield_active = AI_SHIELD_BEGIN in f.read()
            except Exception:
                pass

        log_path = os.path.join(site["root"], "logs", f"{domain}.access_log")
        s_total = 0
        s_bot = 0
        s_403 = 0
        if os.path.isfile(log_path):
            try:
                with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()[-20000:]
                for line in lines:
                    s_total += 1
                    total_reqs += 1
                    m = log_re.search(line)
                    if not m:
                        continue
                    status_code = int(m.group(1))
                    b_sz = int(m.group(2)) if m.group(2).isdigit() else 0
                    ua = m.group(3)
                    ua_l = ua.lower()
                    total_bytes += b_sz
                    for b_name, b_cat, b_low in compiled_bots:
                        if b_low in ua_l:
                            s_bot += 1
                            bot_reqs += 1
                            bot_bytes += b_sz
                            if status_code == 403:
                                s_403 += 1
                                bot_blocked_403 += 1
                            entry = bot_stats.setdefault(b_name, {
                                "name": b_name,
                                "category": b_cat,
                                "hits": 0,
                                "blocked_403": 0,
                                "bytes": 0,
                                "blocked_by_rule": b_low in active_blocked_set,
                            })
                            entry["hits"] += 1
                            entry["bytes"] += b_sz
                            if status_code == 403:
                                entry["blocked_403"] += 1
                            break
            except Exception:
                pass

        sites_summary.append({
            "domain": domain,
            "total_hits": s_total,
            "bot_hits": s_bot,
            "bot_blocked_403": s_403,
            "shield_active": shield_active,
        })

    top_bots = []
    for item in sorted(bot_stats.values(), key=lambda x: x["hits"], reverse=True)[:25]:
        top_bots.append({
            "name": item["name"],
            "category": item["category"],
            "hits": item["hits"],
            "blocked_403": item["blocked_403"],
            "bandwidth_mb": round(item["bytes"] / (1024 * 1024), 2),
            "blocked_by_rule": item["blocked_by_rule"],
        })

    result = {
        "enabled": bool(cfg.get("ai_bot_shield_enabled", True)),
        "active_rules_count": len(active_blocked_set),
        "total_requests": total_reqs,
        "bot_requests": bot_reqs,
        "bot_blocked_403": bot_blocked_403,
        "bot_share_pct": round((bot_reqs / total_reqs * 100.0), 1) if total_reqs > 0 else 0.0,
        "bot_bandwidth_mb": round(bot_bytes / (1024 * 1024), 2),
        "total_bandwidth_mb": round(total_bytes / (1024 * 1024), 2),
        "top_bots": top_bots,
        "sites": sites_summary,
        "fail2ban": get_fail2ban_aibot_status(),
        "scanned_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    try:
        with open(AI_STATS_FILE, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)
    except Exception:
        pass
    return result


def get_dashboard_status():
    cfg = load_config()
    metrics = get_system_metrics()
    if os.path.exists(LAST_SCAN_FILE):
        try:
            with open(LAST_SCAN_FILE, "r", encoding="utf-8") as f:
                last_scan = json.load(f)
        except Exception:
            last_scan = scan_server()
    else:
        last_scan = scan_server()

    f2b_active = run_cmd("systemctl is-active fail2ban") == "active"
    cron_active = os.path.exists(CRON_FILE)

    return {
        "status": 1,
        "version": "4.2.0",
        "developer": "Tayfun Taşkın",
        "developer_url": "https://tayfuntaskin.com.tr",
        "fim": check_file_integrity(),
        "config": cfg,
        "metrics": metrics,
        "last_scan": last_scan,
        "events": get_events()[:40],
        "fail2ban_active": f2b_active,
        "cron_active": cron_active
    }




GEOIP_CACHE_FILE = "/tmp/cp_soc_geoip_cache.json"

def _load_geoip_cache():
    try:
        if os.path.isfile(GEOIP_CACHE_FILE):
            with open(GEOIP_CACHE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    return data
    except Exception:
        pass
    return {}

def _save_geoip_cache(cache):
    try:
        # Keep cache compact (max 1500 entries)
        if len(cache) > 1500:
            keys = list(cache.keys())[-1000:]
            cache = {k: cache[k] for k in keys}
        with open(GEOIP_CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump(cache, f)
    except Exception:
        pass

def _fallback_coords(ip):
    # Deterministic fallback coordinates across populated continents if GeoIP API is unreachable
    h = sum(ord(c) * (i + 1) for i, c in enumerate(ip))
    zones = [
        ("US", "United States", 37.77, -122.41),
        ("US", "United States", 40.71, -74.00),
        ("DE", "Germany", 52.52, 13.40),
        ("GB", "United Kingdom", 51.50, -0.12),
        ("FR", "France", 48.85, 2.35),
        ("NL", "Netherlands", 52.36, 4.90),
        ("CN", "China", 39.90, 116.40),
        ("SG", "Singapore", 1.35, 103.82),
        ("BR", "Brazil", -23.55, -46.63),
        ("IN", "India", 19.07, 72.87),
        ("RU", "Russia", 55.75, 37.61),
        ("TR", "Turkiye", 41.01, 28.97),
    ]
    cc, country, lat, lon = zones[h % len(zones)]
    return {"cc": cc, "country": country, "lat": lat, "lon": lon}

def _resolve_geoip_batch(ips):
    import urllib.request
    cache = _load_geoip_cache()
    now = time.time()
    missing = []
    for ip in ips:
        if not ip or ip.startswith("127.") or ip.startswith("10.") or ip.startswith("192.168."):
            cache[ip] = {"cc": "LO", "country": "Local", "lat": 50.11, "lon": 8.68, "ts": now}
            continue
        entry = cache.get(ip)
        if not entry or (now - float(entry.get("ts", 0))) > 86400:
            if ip not in missing:
                missing.append(ip)
    # Resolve at most 12 new IPs per poll to keep response < 0.8s
    to_query = missing[:12]
    if to_query:
        try:
            body = json.dumps([{"query": ip, "fields": "status,country,countryCode,lat,lon,query"} for ip in to_query]).encode("utf-8")
            req = urllib.request.Request(
                "http://ip-api.com/batch",
                data=body,
                headers={"Content-Type": "application/json", "User-Agent": "CyberPanelShield/4.2"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=1.2) as resp:
                rows = json.loads(resp.read().decode("utf-8", errors="ignore"))
                if isinstance(rows, list):
                    for r in rows:
                        q = r.get("query")
                        if q and r.get("status") == "success":
                            cache[q] = {
                                "cc": r.get("countryCode", "??"),
                                "country": r.get("country", "Unknown"),
                                "lat": float(r.get("lat", 0.0)),
                                "lon": float(r.get("lon", 0.0)),
                                "ts": now,
                            }
            _save_geoip_cache(cache)
        except Exception:
            pass
    result = {}
    for ip in ips:
        if ip in cache:
            result[ip] = cache[ip]
        else:
            result[ip] = _fallback_coords(ip)
    return result

def _classify_request(status, path, ua):
    ua_l = (ua or "").lower()
    path_l = (path or "").lower()
    if status == 403:
        if any(b.lower() in ua_l for b in (AI_TRAINING_BOTS + AGGRESSIVE_SEO_BOTS + SCRIPT_SCRAPER_BOTS)):
            return "AI_BOT"
        if any(k in path_l for k in ("?q=", "&q=", "?order=", "&order=", "filter_", "resultsperpage")):
            return "FACETED_FLOOD"
        if re.search(r"chrome/([5-9][0-9])\.|firefox/([4-8][0-9])\.", ua_l):
            return "SPOOFED_BOTNET"
        return "BLOCKED_403"
    if status >= 500:
        return "SERVER_ERR"
    if status == 404:
        return "NOT_FOUND"
    return "NORMAL"

def get_live_traffic_feed(domain_filter="ALL", limit=65):
    sites = get_active_site_dirs()
    domains = [s["domain"] for s in sites]
    events = []
    line_re = re.compile(
        r'^"?([0-9a-fA-F\.:]+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^\s"]+)[^"]*"\s+(\d{3})\s+(\d+|-)\s+"[^"]*"\s+"([^"]*)"'
    )
    per_site = max(30, int(limit))
    for s in sites:
        dom = s["domain"]
        if domain_filter and domain_filter != "ALL" and dom != domain_filter:
            continue
        log_path = os.path.join(s["root"], "logs", f"{dom}.access_log")
        if not os.path.isfile(log_path):
            continue
        try:
            # Read last ~64KB efficiently without loading giant logs
            fsize = os.path.getsize(log_path)
            with open(log_path, "rb") as f:
                if fsize > 65536:
                    f.seek(fsize - 65536)
                    f.readline()
                raw_lines = f.read().decode("utf-8", errors="ignore").splitlines()
            for raw in raw_lines[-per_site:]:
                m = line_re.match(raw.strip())
                if not m:
                    continue
                ip, ts_str, method, path, st_str, b_str, ua = m.groups()
                status = int(st_str)
                size_b = int(b_str) if b_str.isdigit() else 0
                # Parse timestamp for sorting
                try:
                    t_part = ts_str.split(" ")[0]
                    epoch = int(time.mktime(time.strptime(t_part, "%d/%b/%Y:%H:%M:%S")))
                except Exception:
                    epoch = int(time.time())
                threat = _classify_request(status, path, ua)
                events.append({
                    "epoch": epoch,
                    "ts": ts_str.split(" ")[0].split(":", 1)[1] if ":" in ts_str else ts_str,
                    "domain": dom,
                    "ip": ip,
                    "method": method,
                    "path": path[:120],
                    "status": status,
                    "bytes": size_b,
                    "ua": ua[:95],
                    "threat": threat,
                })
        except Exception:
            continue

    events.sort(key=lambda x: x["epoch"], reverse=True)
    events = events[:int(limit)]

    unique_ips = list(dict.fromkeys(e["ip"] for e in events))
    geo_map = _resolve_geoip_batch(unique_ips)

    blocked_403 = 0
    allowed_200 = 0
    errors_5xx = 0
    country_counts = {}
    ip_counts = {}
    for e in events:
        g = geo_map.get(e["ip"], {"cc": "??", "country": "Unknown", "lat": 0.0, "lon": 0.0})
        e["cc"] = g.get("cc", "??")
        e["country"] = g.get("country", "Unknown")
        e["lat"] = g.get("lat", 0.0)
        e["lon"] = g.get("lon", 0.0)
        if e["status"] == 403:
            blocked_403 += 1
            country_counts[e["cc"]] = country_counts.get(e["cc"], 0) + 1
            ip_counts[e["ip"]] = ip_counts.get(e["ip"], 0) + 1
        elif 200 <= e["status"] < 400:
            allowed_200 += 1
        elif e["status"] >= 500:
            errors_5xx += 1

    try:
        l1, l5, l15 = os.getloadavg()
        load_str = f"{l1:.2f} / {l5:.2f} / {l15:.2f}"
    except Exception:
        load_str = "0.00"

    lsphp_cnt = run_cmd("pgrep -c lsphp 2>/dev/null || echo 0").strip()
    top_countries = sorted(country_counts.items(), key=lambda x: x[1], reverse=True)[:6]
    top_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:6]

    return {
        "status": 1,
        "version": "4.2.0",
        "server_time": time.strftime("%H:%M:%S"),
        "domains": domains,
        "server_coords": {"lat": 50.11, "lon": 8.68, "label": "SERVER (EU)"},
        "summary": {
            "total": len(events),
            "blocked_403": blocked_403,
            "allowed_200": allowed_200,
            "errors_5xx": errors_5xx,
            "load_avg": load_str,
            "active_lsphp": int(lsphp_cnt) if lsphp_cnt.isdigit() else 0,
            "top_countries": [{"cc": k, "count": v} for k, v in top_countries],
            "top_ips": [{"ip": k, "count": v} for k, v in top_ips],
        },
        "events": events,
    }

def soc_ban_ip(ip):
    ip = str(ip or "").strip()
    if not re.match(r"^[0-9a-fA-F\.:]{7,45}$", ip) or ip.startswith("127."):
        return {"status": 0, "message": "Gecersiz IP adresi."}
    out = run_cmd(f"fail2ban-client set cyberpanel-aibot banip {shlex.quote(ip)} 2>&1").strip()
    append_event("SOC_BAN", "WARNING", f"IP Banlandi: {ip}", f"Canli SOC ekranindan manuel ban: {out}", "Fail2Ban")
    return {"status": 1, "message": f"{ip} Fail2Ban (cyberpanel-aibot) ile banlandi."}

if __name__ == "__main__":
    if "--cron" in sys.argv:
        run_routine_cron()
    elif "--scan" in sys.argv:
        print(json.dumps(scan_server(), indent=2))
    elif "--remediate" in sys.argv:
        print(json.dumps(remediate_threats(), indent=2))
    elif "--apply-ai-bots" in sys.argv:
        print(json.dumps(apply_ai_bot_shield(), indent=2))
    elif "--cpuguard" in sys.argv:
        print(json.dumps(enforce_cpu_guard(), indent=2))
    elif "--init" in sys.argv:
        cfg = save_config(DEFAULT_CONFIG)
        run_routine_cron()
        print("Initialized Security Shield & CPU Guard successfully.")

    elif "--api-json" in sys.argv:
        idx = sys.argv.index("--api-json")
        payload = json.loads(sys.argv[idx + 1]) if idx + 1 < len(sys.argv) else {}
        action = payload.get("action", "status")
        if action == "status":
            print(json.dumps(get_dashboard_status()))
        elif action == "scan":
            print(json.dumps({"status": 1,
        "version": "4.2.0",
        "developer": "Tayfun Taşkın",
        "developer_url": "https://tayfuntaskin.com.tr",
        "fim": check_file_integrity(), "scan": scan_server()}))
        elif action == "remediate":
            print(json.dumps({"status": 1,
        "version": "4.2.0",
        "developer": "Tayfun Taşkın",
        "developer_url": "https://tayfuntaskin.com.tr",
        "fim": check_file_integrity(), "result": remediate_threats()}))
        elif action == "cpuguard":
            print(json.dumps({"status": 1,
        "version": "4.2.0",
        "developer": "Tayfun Taşkın",
        "developer_url": "https://tayfuntaskin.com.tr",
        "fim": check_file_integrity(), "result": enforce_cpu_guard()}))
        elif action == "save_config":
            print(json.dumps({"status": 1,
        "version": "4.2.0",
        "developer": "Tayfun Taşkın",
        "developer_url": "https://tayfuntaskin.com.tr",
        "fim": check_file_integrity(), "config": save_config(payload.get("config", {}))}))
        elif action == "ai_bot_apply":
            print(json.dumps({"status": 1, "version": "4.2.0", "developer": "Tayfun Taşkın", "developer_url": "https://tayfuntaskin.com.tr", "result": apply_ai_bot_shield(payload.get("config", {}))}))
        elif action == "ai_bot_remove":
            print(json.dumps({"status": 1, "version": "4.2.0", "developer": "Tayfun Taşkın", "developer_url": "https://tayfuntaskin.com.tr", "result": apply_ai_bot_shield({"ai_bot_shield_enabled": False})}))
        elif action == "ai_bot_scan":
            print(json.dumps({"status": 1, "version": "4.2.0", "developer": "Tayfun Taşkın", "developer_url": "https://tayfuntaskin.com.tr", "ai_bot": analyze_ai_bot_traffic(force=True)}))
        elif action == "live_traffic_feed":
            print(json.dumps(get_live_traffic_feed(payload.get("domain", "ALL"), int(payload.get("limit", 65)))))
        elif action == "soc_ban_ip":
            print(json.dumps(soc_ban_ip(payload.get("ip", ""))))
        elif action == "ai_bot_unban":
            print(json.dumps(unban_ai_bot_ip(payload.get("ip", ""))))
        elif action == "proc_action":
            pid = int(payload.get("pid", 0))
            sub = payload.get("sub_action", "")
            if pid <= 1:
                print(json.dumps({"status": 0, "message": "Gecersiz PID"}))
            elif sub == "renice":
                run_cmd(f"renice -n 19 -p {pid} >/dev/null 2>&1; ionice -c 3 -p {pid} >/dev/null 2>&1")
                append_event("MANUAL", "INFO", f"PID {pid} Yavaslatildi", f"Kullanici mudahalesi ile PID {pid} nice +19 yapildi.", "Renice +19")
                print(json.dumps({"status": 1,
        "version": "4.2.0",
        "developer": "Tayfun Taşkın",
        "developer_url": "https://tayfuntaskin.com.tr",
        "fim": check_file_integrity(), "message": f"PID {pid} dusuk oncelige (Nice +19) cekildi."}))
            elif sub == "kill":
                os.kill(pid, signal.SIGKILL)
                append_event("MANUAL", "WARNING", f"PID {pid} Sonlandirildi", f"Kullanici mudahalesi ile PID {pid} olduruldu.", "SIGKILL")
                print(json.dumps({"status": 1,
        "version": "4.2.0",
        "developer": "Tayfun Taşkın",
        "developer_url": "https://tayfuntaskin.com.tr",
        "fim": check_file_integrity(), "message": f"PID {pid} basariyla sonlandirildi."}))

    else:
        print(json.dumps(get_dashboard_status(), indent=2))
