#!/usr/bin/env python3
"""
NET-PULSE -- Internet Quality Monitor
Real-time network diagnostics dashboard at http://localhost:5555
"""

import subprocess, platform, time, threading, json, socket, os, re, sqlite3
import urllib.request, urllib.error
import queue as _queue
from collections import deque
from datetime import datetime, timezone
from flask import Flask, Response, jsonify, request, make_response

# ── Config ────────────────────────────────────────────────────────────────────
PING_HOSTS = [
    {"name": "Cloudflare", "host": "1.1.1.1"},
    {"name": "Google DNS", "host": "8.8.8.8"},
    {"name": "OpenDNS",    "host": "208.67.222.222"},
]
DNS_HOSTS    = ["google.com", "github.com", "cloudflare.com"]
HTTP_TARGETS = [
    {"name": "Google",     "url": "https://www.google.com"},
    {"name": "Cloudflare", "url": "https://www.cloudflare.com"},
]
OUTAGE_HOSTS   = ["1.1.1.1", "8.8.8.8", "9.9.9.9", "76.76.2.0", "149.112.112.112"]
POLL_INTERVAL  = 3
HISTORY_POINTS = 120
DB_WRITE_EVERY = 10        # write to DB every N polls (~30 s)
DB_PATH        = os.path.join(os.path.dirname(os.path.abspath(__file__)), "netpulse.db")
SESSION_START  = datetime.now(timezone.utc).isoformat()

# ── Database ──────────────────────────────────────────────────────────────────
def db_connect():
    c = sqlite3.connect(DB_PATH, check_same_thread=False)
    c.row_factory = sqlite3.Row
    return c

def init_db():
    c = db_connect()
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript("""
        CREATE TABLE IF NOT EXISTS readings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            ping_avg REAL, ping_min REAL, ping_max REAL,
            packet_loss REAL, jitter REAL,
            dns_time REAL, http_time REAL, quality TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_r_ts ON readings(ts);
        CREATE TABLE IF NOT EXISTS profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            created_at TEXT NOT NULL,
            summary TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY, value TEXT NOT NULL
        );
    """)
    defaults = {"thresh_latency": "150", "thresh_loss": "5",
                "thresh_jitter": "50",   "thresh_dns": "300"}
    for k, v in defaults.items():
        c.execute("INSERT OR IGNORE INTO settings VALUES (?,?)", (k, v))
    c.commit()
    c.close()

def db_write_reading(snap):
    try:
        c = db_connect()
        c.execute("""INSERT INTO readings
            (ts,ping_avg,ping_min,ping_max,packet_loss,jitter,dns_time,http_time,quality)
            VALUES (?,?,?,?,?,?,?,?,?)""",
            (snap["ts"], snap.get("ping_avg"), snap.get("ping_min"), snap.get("ping_max"),
             snap.get("packet_loss"), snap.get("jitter"), snap.get("dns_time"),
             snap.get("http_time"), snap.get("quality")))
        c.commit()
        c.close()
    except Exception:
        pass

def db_get_settings():
    c = db_connect()
    rows = c.execute("SELECT key,value FROM settings").fetchall()
    c.close()
    return {r["key"]: r["value"] for r in rows}

def db_save_settings(data):
    c = db_connect()
    for k, v in data.items():
        c.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (k, str(v)))
    c.commit()
    c.close()

def db_hourly_summary(hours=24):
    c = db_connect()
    rows = c.execute("""
        SELECT strftime('%Y-%m-%d %H:00', ts) as bucket,
               ROUND(AVG(ping_avg),1) as ping, ROUND(AVG(packet_loss),1) as loss,
               ROUND(AVG(jitter),1) as jitter, COUNT(*) as n
        FROM readings WHERE ts > datetime('now', ?)
        GROUP BY bucket ORDER BY bucket
    """, (f"-{hours} hours",)).fetchall()
    c.close()
    return [dict(r) for r in rows]

def db_daily_summary(days=7):
    c = db_connect()
    rows = c.execute("""
        SELECT strftime('%Y-%m-%d', ts) as bucket,
               ROUND(AVG(ping_avg),1) as ping, ROUND(AVG(packet_loss),1) as loss,
               ROUND(AVG(jitter),1) as jitter, COUNT(*) as n
        FROM readings WHERE ts > datetime('now', ?)
        GROUP BY bucket ORDER BY bucket
    """, (f"-{days} days",)).fetchall()
    c.close()
    return [dict(r) for r in rows]

def db_uptime_stats():
    try:
        c = db_connect()
        sess_total = c.execute("SELECT COUNT(*) FROM readings WHERE ts > ?",
                               (SESSION_START,)).fetchone()[0]
        sess_good  = c.execute("""SELECT COUNT(*) FROM readings
            WHERE ts > ? AND quality IN ('EXCELLENT','GOOD','FAIR')""",
                               (SESSION_START,)).fetchone()[0]
        all_total  = c.execute("SELECT COUNT(*) FROM readings").fetchone()[0]
        all_good   = c.execute("""SELECT COUNT(*) FROM readings
            WHERE quality IN ('EXCELLENT','GOOD','FAIR')""").fetchone()[0]
        last_bad   = c.execute("""SELECT ts FROM readings
            WHERE quality IN ('POOR','CRITICAL') ORDER BY ts DESC LIMIT 1""").fetchone()
        c.close()
        return {
            "session_pct":  round(sess_good / sess_total * 100, 1) if sess_total else 100.0,
            "alltime_pct":  round(all_good  / all_total  * 100, 1) if all_total  else 100.0,
            "last_degraded": last_bad[0] if last_bad else None,
            "session_samples": sess_total,
        }
    except Exception:
        return {"session_pct": 100.0, "alltime_pct": 100.0,
                "last_degraded": None, "session_samples": 0}

def db_save_profile(name, summary):
    c = db_connect()
    c.execute("INSERT INTO profiles (name, created_at, summary) VALUES (?,?,?)",
              (name, datetime.now(timezone.utc).isoformat(), json.dumps(summary)))
    c.commit()
    pid = c.execute("SELECT last_insert_rowid()").fetchone()[0]
    c.close()
    return pid

def db_list_profiles():
    c = db_connect()
    rows = c.execute("SELECT * FROM profiles ORDER BY created_at DESC").fetchall()
    c.close()
    result = []
    for r in rows:
        d = dict(r)
        d["summary"] = json.loads(d["summary"])
        result.append(d)
    return result

def db_delete_profile(pid):
    c = db_connect()
    c.execute("DELETE FROM profiles WHERE id=?", (pid,))
    c.commit()
    c.close()

# ── State ─────────────────────────────────────────────────────────────────────
history = {
    "timestamps":  deque(maxlen=HISTORY_POINTS),
    "ping_avg":    deque(maxlen=HISTORY_POINTS),
    "ping_min":    deque(maxlen=HISTORY_POINTS),
    "ping_max":    deque(maxlen=HISTORY_POINTS),
    "packet_loss": deque(maxlen=HISTORY_POINTS),
    "jitter":      deque(maxlen=HISTORY_POINTS),
    "dns_time":    deque(maxlen=HISTORY_POINTS),
    "http_time":   deque(maxlen=HISTORY_POINTS),
    "per_host":    {h["name"]: deque(maxlen=HISTORY_POINTS) for h in PING_HOSTS},
}
latest         = {}
state_lock     = threading.Lock()
sse_clients    = []
sse_lock       = threading.Lock()
event_log      = []
event_log_lock = threading.Lock()
MAX_LOG        = 5000
poll_count     = 0
poll_lock      = threading.Lock()
uptime_cache   = {"session_pct": 100.0, "alltime_pct": 100.0,
                  "last_degraded": None, "session_samples": 0}
outage_cache   = {"scope": None, "checked_at": None}
outage_lock    = threading.Lock()
traceroute_state = {"running": False, "result": None}
tr_lock        = threading.Lock()

# ── Measurement helpers ───────────────────────────────────────────────────────
def ping_host(host, count=4, timeout=2):
    system = platform.system().lower()
    cmd = (["ping", "-n", str(count), "-w", str(timeout * 1000), host]
           if system == "windows"
           else ["ping", "-c", str(count), "-W", str(timeout), host])
    try:
        out = subprocess.run(cmd, capture_output=True, text=True,
                             timeout=timeout * count + 5).stdout
    except Exception:
        return None
    loss = 100.0
    m = re.search(r"(\d+(?:\.\d+)?)\s*%\s*(?:packet\s+)?loss", out, re.I)
    if m:
        loss = float(m.group(1))
    if system == "windows":
        s = re.search(r"Minimum\s*=\s*(\d+)ms.*Maximum\s*=\s*(\d+)ms.*Average\s*=\s*(\d+)ms",
                      out, re.I | re.S)
        if s:
            return float(s.group(3)), float(s.group(1)), float(s.group(2)), loss
    else:
        s = re.search(r"min/avg/max(?:/\w+)?\s*=\s*([\d.]+)/([\d.]+)/([\d.]+)", out)
        if s:
            return float(s.group(2)), float(s.group(1)), float(s.group(3)), loss
    return None

def measure_dns():
    times = []
    for h in DNS_HOSTS:
        try:
            t0 = time.perf_counter()
            socket.getaddrinfo(h, 80)
            times.append((time.perf_counter() - t0) * 1000)
        except Exception:
            pass
    return round(sum(times) / len(times), 2) if times else None

def measure_http():
    times = []
    for t in HTTP_TARGETS:
        try:
            t0 = time.perf_counter()
            urllib.request.urlopen(
                urllib.request.Request(t["url"], method="HEAD",
                    headers={"User-Agent": "NetMonitor/1.0"}), timeout=5)
            times.append((time.perf_counter() - t0) * 1000)
        except Exception:
            pass
    return round(sum(times) / len(times), 2) if times else None

def quality_label(avg_ms, loss_pct):
    if avg_ms is None:                       return "NO SIGNAL"
    if loss_pct >= 20:                       return "CRITICAL"
    if avg_ms > 200 or loss_pct >= 10:       return "POOR"
    if avg_ms > 100 or loss_pct >= 5:        return "FAIR"
    if avg_ms > 50:                          return "GOOD"
    return "EXCELLENT"

def get_isp_info():
    try:
        req = urllib.request.Request("https://ipapi.co/json/",
                                     headers={"User-Agent": "NetMonitor/1.0"})
        with urllib.request.urlopen(req, timeout=8) as r:
            d = json.loads(r.read().decode())
        return {"ip": d.get("ip","?"), "isp": d.get("org","?"),
                "city": d.get("city",""), "region": d.get("region",""),
                "country": d.get("country_name",""), "timezone": d.get("timezone","")}
    except Exception:
        return {"ip": "Unavailable", "isp": "Could not fetch",
                "city": "", "region": "", "country": "", "timezone": ""}

def run_speedtest():
    res = {"download_mbps": None, "upload_mbps": None, "error": None}
    try:
        req = urllib.request.Request("https://speed.cloudflare.com/__down?bytes=10000000",
                                     headers={"User-Agent": "NetMonitor/1.0"})
        t0 = time.perf_counter()
        with urllib.request.urlopen(req, timeout=30) as r:
            data = r.read()
        res["download_mbps"] = round((len(data) / 1e6 * 8) / (time.perf_counter() - t0), 2)
    except Exception as e:
        res["error"] = f"Download failed: {e}"
    try:
        payload = b"\x00" * 5_000_000
        req = urllib.request.Request("https://speed.cloudflare.com/__up", data=payload,
            headers={"Content-Type": "application/octet-stream",
                     "User-Agent": "NetMonitor/1.0"})
        t0 = time.perf_counter()
        with urllib.request.urlopen(req, timeout=30) as r:
            r.read()
        res["upload_mbps"] = round((len(payload) / 1e6 * 8) / (time.perf_counter() - t0), 2)
    except Exception as e:
        res["error"] = (res["error"] or "") + f" Upload failed: {e}"
    return res

# ── Traceroute ────────────────────────────────────────────────────────────────
def run_traceroute(target="8.8.8.8"):
    system = platform.system().lower()
    if system == "windows":
        cmd = ["tracert", "-h", "20", "-w", "1000", target]
    else:
        cmd = ["traceroute", "-m", "20", "-w", "2", target]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=90).stdout
    except Exception as e:
        return {"error": str(e), "hops": [], "target": target}

    hops = []
    if system == "windows":
        for line in out.splitlines():
            m = re.match(r"\s*(\d+)\s+(.+)", line)
            if not m:
                continue
            hop_n, rest = int(m.group(1)), m.group(2).strip()
            if re.search(r"Request timed out|^\*", rest, re.I):
                hops.append({"hop": hop_n, "host": "*", "avg_ms": None, "timeout": True})
            else:
                times = re.findall(r"(\d+)\s*ms", rest)
                addr  = re.search(r"(\d+\.\d+\.\d+\.\d+|[a-zA-Z][\w\.\-]+)", rest)
                avg   = round(sum(int(t) for t in times) / len(times), 1) if times else None
                hops.append({"hop": hop_n,
                             "host": addr.group(1) if addr else rest,
                             "avg_ms": avg, "timeout": False})
    else:
        for line in out.splitlines():
            m = re.match(r"\s*(\d+)\s+(.+)", line)
            if not m:
                continue
            hop_n, rest = int(m.group(1)), m.group(2).strip()
            if re.match(r"\*[\s\*]*$", rest):
                hops.append({"hop": hop_n, "host": "*", "avg_ms": None, "timeout": True})
            else:
                times = [float(t) for t in re.findall(r"([\d.]+)\s*ms", rest)]
                addr  = re.search(r"([\d.]+\.[\d.]+\.[\d.]+\.[\d.]+|[a-zA-Z][\w\.\-]+)", rest)
                avg   = round(sum(times) / len(times), 1) if times else None
                hops.append({"hop": hop_n,
                             "host": addr.group(1) if addr else rest.split()[0],
                             "avg_ms": avg, "timeout": False})
    return {"hops": hops, "target": target, "error": None}

# ── Outage Check ──────────────────────────────────────────────────────────────
def check_outage_scope():
    """Ping 5 diverse hosts quickly. Returns 'local', 'isp', or 'widespread'."""
    system = platform.system().lower()
    ok = 0
    for host in OUTAGE_HOSTS:
        cmd = (["ping", "-n", "1", "-w", "1500", host]
               if system == "windows"
               else ["ping", "-c", "1", "-W", "2", host])
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=4)
            loss_m = re.search(r"(\d+)\s*%\s*(?:packet\s+)?loss", r.stdout, re.I)
            if loss_m and float(loss_m.group(1)) < 100:
                ok += 1
        except Exception:
            pass
    if ok >= 4:   return "local"
    if ok >= 2:   return "isp"
    return "widespread"

# ── Event log ─────────────────────────────────────────────────────────────────
def log_event(level, message, data=None):
    entry = {"ts": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
             "level": level, "message": message}
    if data:
        entry.update(data)
    with event_log_lock:
        event_log.append(entry)
        if len(event_log) > MAX_LOG:
            event_log.pop(0)

# ── Poll loop ─────────────────────────────────────────────────────────────────
def poll_loop():
    global poll_count, uptime_cache, outage_cache

    while True:
        ts = datetime.now(timezone.utc).isoformat()

        # Ping hosts
        host_results = {}
        all_avgs, all_losses, all_mins, all_maxs = [], [], [], []
        for h in PING_HOSTS:
            r = ping_host(h["host"])
            if r:
                avg, mn, mx, loss = r
                host_results[h["name"]] = {"avg": avg, "min": mn, "max": mx, "loss": loss}
                all_avgs.append(avg); all_losses.append(loss)
                all_mins.append(mn);  all_maxs.append(mx)
            else:
                host_results[h["name"]] = None

        ping_avg  = round(sum(all_avgs)   / len(all_avgs),   1) if all_avgs   else None
        ping_min  = round(min(all_mins),                      1) if all_mins   else None
        ping_max  = round(max(all_maxs),                      1) if all_maxs   else None
        loss_avg  = round(sum(all_losses) / len(all_losses),  1) if all_losses else 100.0
        jitter    = round(ping_max - ping_min, 1) if ping_min is not None else None
        dns_time  = measure_dns()
        http_time = measure_http()
        quality   = quality_label(ping_avg, loss_avg)

        snapshot = {
            "ts": ts, "ping_avg": ping_avg, "ping_min": ping_min, "ping_max": ping_max,
            "packet_loss": loss_avg, "jitter": jitter, "dns_time": dns_time,
            "http_time": http_time, "quality": quality, "hosts": host_results,
        }

        with poll_lock:
            poll_count += 1
            do_db_write = (poll_count % DB_WRITE_EVERY == 0)

        with state_lock:
            history["timestamps"].append(ts)
            history["ping_avg"].append(ping_avg);    history["ping_min"].append(ping_min)
            history["ping_max"].append(ping_max);    history["packet_loss"].append(loss_avg)
            history["jitter"].append(jitter);        history["dns_time"].append(dns_time)
            history["http_time"].append(http_time)
            for name, val in host_results.items():
                history["per_host"][name].append(val["avg"] if val else None)
            prev_quality = latest.get("quality")
            latest.update(snapshot)

        if do_db_write:
            db_write_reading(snapshot)
            uptime_cache = db_uptime_stats()

        # Outage check when connection is bad (rate-limited to once per 2 min)
        if quality in ("CRITICAL", "POOR"):
            with outage_lock:
                last_check = outage_cache.get("checked_at")
                age = (time.time() - last_check) if last_check else 999
            if age > 120:
                scope = check_outage_scope()
                with outage_lock:
                    outage_cache = {"scope": scope, "checked_at": time.time()}
        elif quality in ("EXCELLENT", "GOOD"):
            with outage_lock:
                outage_cache = {"scope": None, "checked_at": None}

        # Event logging
        log_event("INFO", "Poll", {"ping_avg": ping_avg, "packet_loss": loss_avg,
                                   "jitter": jitter, "quality": quality})
        if loss_avg and loss_avg > 5:
            log_event("WARN" if loss_avg < 20 else "CRITICAL",
                      f"Packet loss {loss_avg:.1f}%", {"packet_loss": loss_avg})
        if ping_avg and ping_avg > 200:
            log_event("WARN", f"High latency {ping_avg:.0f} ms", {"ping_avg": ping_avg})
        if quality != prev_quality and prev_quality is not None:
            lvl = "CRITICAL" if quality in ("CRITICAL","POOR") else \
                  "WARN" if quality == "FAIR" else "INFO"
            log_event(lvl, f"Quality {prev_quality} -> {quality}")

        # Build SSE payload
        with outage_lock:
            o_scope = outage_cache.get("scope")
        payload = json.dumps({**snapshot,
                              "uptime": uptime_cache,
                              "outage_scope": o_scope})
        sse_msg = "data: " + payload + "\n\n"

        with sse_lock:
            dead = []
            for q in sse_clients:
                try:
                    q.put_nowait(sse_msg)
                except Exception:
                    dead.append(q)
            for d in dead:
                sse_clients.remove(d)

        time.sleep(POLL_INTERVAL)

# ── Flask ─────────────────────────────────────────────────────────────────────
app = Flask(__name__)

# ── Dashboard HTML ────────────────────────────────────────────────────────────
DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>NET-PULSE - Internet Monitor</title>
<link href="https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Barlow:wght@300;400;600;700;900&display=swap" rel="stylesheet">
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<style>
:root {
  --bg:#080c10; --panel:#0d1520; --border:#1a2a40;
  --accent:#00e5ff; --green:#00ff88; --amber:#ffb300; --red:#ff3d3d;
  --dim:#3a5070; --text:#c8dff0;
  --mono:'Share Tech Mono',monospace; --sans:'Barlow',sans-serif;
}
*{margin:0;padding:0;box-sizing:border-box}
body{background:var(--bg);color:var(--text);font-family:var(--sans);min-height:100vh;overflow-x:hidden}
body::after{content:'';position:fixed;inset:0;background:repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,0,0,.03) 2px,rgba(0,0,0,.03) 4px);pointer-events:none;z-index:9999}

/* Tooltips */
[data-tip]{position:relative;cursor:help}
[data-tip]::after{content:attr(data-tip);position:absolute;bottom:calc(100% + 10px);left:50%;transform:translateX(-50%);background:#0a1828;border:1px solid var(--accent);color:var(--text);font-family:var(--sans);font-size:.72rem;line-height:1.5;padding:8px 12px;border-radius:4px;width:max-content;max-width:240px;white-space:normal;z-index:10000;opacity:0;pointer-events:none;transition:opacity .2s;box-shadow:0 4px 20px rgba(0,0,0,.5)}
[data-tip]::before{content:'';position:absolute;bottom:calc(100% + 4px);left:50%;transform:translateX(-50%);border:6px solid transparent;border-top-color:var(--accent);z-index:10001;opacity:0;pointer-events:none;transition:opacity .2s}
[data-tip]:hover::after,[data-tip]:hover::before{opacity:1}

/* Header */
header{display:flex;align-items:center;justify-content:space-between;padding:14px 32px;border-bottom:1px solid var(--border);background:linear-gradient(90deg,#0a1520,#060c14);gap:16px;flex-wrap:wrap}
.logo{font-family:var(--mono);font-size:1.3rem;letter-spacing:4px;color:var(--accent);text-shadow:0 0 20px rgba(0,229,255,.4)}
.logo span{color:var(--dim)}
.hdr-center{display:flex;align-items:center;gap:20px;flex:1;justify-content:center;flex-wrap:wrap}
.uptime-mini{font-family:var(--mono);font-size:.68rem;letter-spacing:2px;color:var(--dim);text-align:center;line-height:1.6}
.uptime-mini strong{color:var(--green);font-size:.9rem}
.hdr-right{display:flex;align-items:center;gap:16px}
#clock{font-family:var(--mono);font-size:.85rem;color:var(--dim);letter-spacing:2px}

/* Bell */
.bell-wrap{position:relative;cursor:pointer}
.bell-icon{font-size:1rem;color:var(--dim);transition:color .2s;display:block;padding:4px}
.bell-wrap:hover .bell-icon{color:var(--accent)}
.bell-badge{position:absolute;top:-2px;right:-2px;background:var(--red);color:#fff;font-family:var(--mono);font-size:.55rem;padding:1px 4px;border-radius:8px;display:none}
#notif-panel{position:absolute;top:calc(100% + 8px);right:0;width:280px;background:#0a1828;border:1px solid var(--border);border-radius:4px;z-index:200;display:none;box-shadow:0 8px 32px rgba(0,0,0,.6)}
.notif-header{display:flex;align-items:center;justify-content:space-between;padding:10px 14px;border-bottom:1px solid var(--border)}
.notif-header span{font-family:var(--mono);font-size:.6rem;letter-spacing:2px;color:var(--dim)}
.notif-clear{font-family:var(--mono);font-size:.6rem;color:var(--dim);cursor:pointer;border:none;background:none;padding:0}
.notif-clear:hover{color:var(--accent)}
#notif-list{max-height:220px;overflow-y:auto;scrollbar-width:thin}
.notif-item{padding:8px 14px;border-bottom:1px solid rgba(26,42,64,.5);font-size:.72rem}
.notif-item .ni-time{font-family:var(--mono);font-size:.6rem;color:var(--dim);display:block;margin-bottom:3px}
.notif-item.ni-warn .ni-msg{color:var(--amber)}
.notif-item.ni-crit .ni-msg{color:var(--red)}
.notif-item.ni-info .ni-msg{color:var(--text)}
.notif-empty{padding:16px;font-size:.75rem;color:var(--dim);text-align:center}

/* Gear */
.gear-btn{background:none;border:1px solid var(--border);color:var(--dim);cursor:pointer;border-radius:3px;padding:5px 10px;font-size:.85rem;transition:all .2s}
.gear-btn:hover{border-color:var(--accent);color:var(--accent)}

/* Status badge */
#status-badge{font-family:var(--mono);font-size:.7rem;letter-spacing:3px;padding:6px 14px;border-radius:3px;font-weight:700;border:1px solid;transition:all .4s}
.badge-EXCELLENT{color:var(--green);border-color:var(--green);background:rgba(0,255,136,.08);text-shadow:0 0 12px var(--green)}
.badge-GOOD{color:var(--accent);border-color:var(--accent);background:rgba(0,229,255,.08);text-shadow:0 0 12px var(--accent)}
.badge-FAIR{color:var(--amber);border-color:var(--amber);background:rgba(255,179,0,.08);text-shadow:0 0 12px var(--amber)}
.badge-POOR{color:var(--red);border-color:var(--red);background:rgba(255,61,61,.08);text-shadow:0 0 12px var(--red)}
.badge-CRITICAL{color:var(--red);border-color:var(--red);background:rgba(255,61,61,.15);animation:blink .8s step-end infinite}
@keyframes blink{50%{opacity:.2}}

/* ISP Bar */
#isp-bar{display:flex;flex-wrap:wrap;gap:0;padding:9px 32px;background:rgba(0,229,255,.03);border-bottom:1px solid var(--border);font-family:var(--mono);font-size:.7rem;color:var(--dim)}
.isp-item{display:flex;align-items:center;gap:8px;padding-right:20px;margin-right:20px;border-right:1px solid var(--border)}
.isp-item:last-child{border-right:none;margin-right:0;padding-right:0}
.isp-label{color:#2a4060;text-transform:uppercase;letter-spacing:2px;font-size:.6rem}
.isp-value{color:var(--text)}
#isp-ip{color:var(--accent)}

/* Main layout */
main{padding:24px 32px;display:grid;gap:20px}

/* Cards */
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:4px;padding:18px;position:relative;overflow:hidden;transition:border-color .3s}
.card::before{content:'';position:absolute;top:0;left:0;right:0;height:2px;background:var(--accent);opacity:.6}
.card-label{font-family:var(--mono);font-size:.58rem;letter-spacing:3px;color:var(--dim);margin-bottom:10px;text-transform:uppercase;display:inline-block}
.card-value{font-family:var(--mono);font-size:2rem;font-weight:400;line-height:1;color:var(--accent);text-shadow:0 0 20px rgba(0,229,255,.3);transition:color .4s,text-shadow .4s}
.card-unit{font-family:var(--mono);font-size:.65rem;color:var(--dim);margin-top:5px;letter-spacing:2px}
.card-sub{font-family:var(--mono);font-size:.6rem;color:var(--dim);margin-top:8px}
.val-good{color:var(--green)!important;text-shadow:0 0 20px rgba(0,255,136,.3)!important}
.val-ok{color:var(--accent)!important;text-shadow:0 0 20px rgba(0,229,255,.3)!important}
.val-warn{color:var(--amber)!important;text-shadow:0 0 20px rgba(255,179,0,.3)!important}
.val-bad{color:var(--red)!important;text-shadow:0 0 20px rgba(255,61,61,.3)!important}

/* Chart section */
.chart-section{background:var(--panel);border:1px solid var(--border);border-radius:4px;overflow:hidden}
.chart-tabs{display:flex;border-bottom:1px solid var(--border)}
.chart-tab{font-family:var(--mono);font-size:.62rem;letter-spacing:2px;padding:10px 20px;cursor:pointer;color:var(--dim);border:none;background:none;border-right:1px solid var(--border);transition:all .2s;text-transform:uppercase}
.chart-tab:hover{color:var(--text);background:rgba(255,255,255,.02)}
.chart-tab.active{color:var(--accent);background:rgba(0,229,255,.05);border-bottom:2px solid var(--accent)}
.chart-pane{display:none;padding:20px}
.chart-pane.active{display:block}
.chart-pane-inner{display:grid;grid-template-columns:2fr 1fr;gap:20px}
.chart-sub-panel{}
.chart-title{font-family:var(--mono);font-size:.62rem;letter-spacing:3px;color:var(--dim);margin-bottom:14px;text-transform:uppercase;display:inline-block}
.chart-wrap{position:relative;height:180px}
.chart-wrap-tall{position:relative;height:200px}
.history-note{font-family:var(--mono);font-size:.6rem;color:var(--dim);margin-top:8px;text-align:center}

/* Speed test */
#speed-panel{background:var(--panel);border:1px solid var(--border);border-radius:4px;padding:22px}
.speed-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:18px;flex-wrap:wrap;gap:12px}
.speed-title{font-family:var(--mono);font-size:.62rem;letter-spacing:3px;color:var(--dim);text-transform:uppercase;display:inline-block}
#run-speedtest-btn{font-family:var(--mono);font-size:.65rem;letter-spacing:2px;padding:8px 18px;border:1px solid var(--accent);border-radius:3px;background:rgba(0,229,255,.07);color:var(--accent);cursor:pointer;transition:all .2s}
#run-speedtest-btn:hover:not(:disabled){background:rgba(0,229,255,.15);box-shadow:0 0 16px rgba(0,229,255,.2)}
#run-speedtest-btn:disabled{opacity:.5;cursor:not-allowed;border-color:var(--dim);color:var(--dim)}
.speed-results{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.speed-box{background:rgba(0,0,0,.2);border:1px solid var(--border);border-radius:4px;padding:18px;text-align:center;transition:border-color .4s}
.speed-box.active{border-color:var(--accent)}
.speed-box-icon{font-size:1.3rem;margin-bottom:6px}
.speed-box-label{font-family:var(--mono);font-size:.58rem;letter-spacing:3px;color:var(--dim);margin-bottom:8px;text-transform:uppercase}
.speed-box-value{font-family:var(--mono);font-size:2.2rem;color:var(--accent);line-height:1;text-shadow:0 0 20px rgba(0,229,255,.3);transition:color .4s}
.speed-box-unit{font-family:var(--mono);font-size:.6rem;color:var(--dim);margin-top:5px;letter-spacing:2px}
.speed-box-context{font-size:.7rem;color:var(--dim);margin-top:8px;min-height:18px}
.progress-wrap{height:3px;background:var(--border);border-radius:2px;margin-top:12px;overflow:hidden}
.progress-bar{height:100%;width:0%;background:var(--accent);border-radius:2px;transition:width .3s;box-shadow:0 0 8px var(--accent)}
#speed-status{font-family:var(--mono);font-size:.65rem;color:var(--dim);margin-top:12px;text-align:center;min-height:18px}

/* Bottom grid */
.bottom-grid{display:grid;grid-template-columns:1fr 1fr;gap:20px}
.panel{background:var(--panel);border:1px solid var(--border);border-radius:4px;padding:20px}
.panel-title{font-family:var(--mono);font-size:.62rem;letter-spacing:3px;color:var(--dim);margin-bottom:14px;text-transform:uppercase;display:inline-block}
.host-row{display:flex;align-items:center;justify-content:space-between;padding:9px 0;border-bottom:1px solid var(--border);gap:10px}
.host-row:last-child{border-bottom:none}
.host-name{font-family:var(--mono);font-size:.78rem;color:var(--text);min-width:90px}
.host-bar-wrap{flex:1;background:rgba(255,255,255,.04);border-radius:2px;height:4px;overflow:hidden}
.host-bar{height:100%;border-radius:2px;background:var(--accent);transition:width .6s}
.host-ping{font-family:var(--mono);font-size:.75rem;color:var(--accent);min-width:62px;text-align:right}
.host-loss{font-family:var(--mono);font-size:.68rem;min-width:44px;text-align:right}
#log-list{list-style:none;max-height:160px;overflow-y:auto;scrollbar-width:thin;scrollbar-color:var(--border) transparent}
#log-list li{font-family:var(--mono);font-size:.68rem;padding:5px 0;border-bottom:1px solid rgba(26,42,64,.4);display:flex;gap:10px;color:var(--dim)}
#log-list li .log-ts{color:#2a4a6a;flex-shrink:0}
#log-list li .log-msg{color:var(--text)}
#log-list li.log-warn .log-msg{color:var(--amber)}
#log-list li.log-bad .log-msg{color:var(--red)}
#log-list li.log-good .log-msg{color:var(--green)}

/* Traceroute */
#traceroute-panel{background:var(--panel);border:1px solid var(--border);border-radius:4px;padding:22px}
.tr-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:16px;flex-wrap:wrap;gap:12px}
.tr-title{font-family:var(--mono);font-size:.62rem;letter-spacing:3px;color:var(--dim);text-transform:uppercase;display:inline-block}
.tr-controls{display:flex;gap:10px;align-items:center}
.tr-target-input{font-family:var(--mono);font-size:.65rem;background:rgba(0,0,0,.3);border:1px solid var(--border);color:var(--text);padding:6px 10px;border-radius:3px;width:160px;transition:border-color .2s}
.tr-target-input:focus{outline:none;border-color:var(--accent)}
#run-traceroute-btn{font-family:var(--mono);font-size:.65rem;letter-spacing:2px;padding:7px 16px;border:1px solid var(--accent);border-radius:3px;background:rgba(0,229,255,.06);color:var(--accent);cursor:pointer;transition:all .2s}
#run-traceroute-btn:hover:not(:disabled){background:rgba(0,229,255,.14)}
#run-traceroute-btn:disabled{opacity:.5;cursor:not-allowed;border-color:var(--dim);color:var(--dim)}
#traceroute-result{overflow-x:auto}
.tr-table{width:100%;border-collapse:collapse;font-family:var(--mono);font-size:.72rem}
.tr-table th{text-align:left;color:var(--dim);font-size:.6rem;letter-spacing:2px;padding:6px 10px;border-bottom:1px solid var(--border);text-transform:uppercase}
.tr-table td{padding:7px 10px;border-bottom:1px solid rgba(26,42,64,.4)}
.tr-table tr:last-child td{border-bottom:none}
.tr-table tr:hover td{background:rgba(0,229,255,.03)}
.hop-ok{color:var(--green)}
.hop-ok-med{color:var(--accent)}
.hop-warn{color:var(--amber)}
.hop-bad{color:var(--red)}
.hop-timeout{color:var(--dim)}
#tr-status{font-family:var(--mono);font-size:.65rem;color:var(--dim);margin-top:10px;text-align:center;min-height:18px}

/* Profiles */
#profiles-panel{background:var(--panel);border:1px solid var(--border);border-radius:4px;padding:22px}
.prof-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:16px;flex-wrap:wrap;gap:12px}
.prof-title{font-family:var(--mono);font-size:.62rem;letter-spacing:3px;color:var(--dim);text-transform:uppercase;display:inline-block}
.prof-save-area{display:flex;gap:10px;align-items:center}
.prof-name-input{font-family:var(--mono);font-size:.65rem;background:rgba(0,0,0,.3);border:1px solid var(--border);color:var(--text);padding:6px 10px;border-radius:3px;width:180px;transition:border-color .2s}
.prof-name-input:focus{outline:none;border-color:var(--accent)}
#save-profile-btn{font-family:var(--mono);font-size:.65rem;letter-spacing:2px;padding:7px 14px;border:1px solid var(--green);border-radius:3px;background:rgba(0,255,136,.05);color:var(--green);cursor:pointer;transition:all .2s}
#save-profile-btn:hover{background:rgba(0,255,136,.12)}
#profiles-list{overflow-x:auto}
.prof-table{width:100%;border-collapse:collapse;font-family:var(--mono);font-size:.72rem}
.prof-table th{text-align:left;color:var(--dim);font-size:.6rem;letter-spacing:2px;padding:6px 10px;border-bottom:1px solid var(--border);text-transform:uppercase}
.prof-table td{padding:7px 10px;border-bottom:1px solid rgba(26,42,64,.4);color:var(--text)}
.prof-table tr:last-child td{border-bottom:none}
.prof-del-btn{font-family:var(--mono);font-size:.6rem;padding:3px 8px;border:1px solid rgba(255,61,61,.4);border-radius:2px;background:transparent;color:var(--red);cursor:pointer;transition:all .2s}
.prof-del-btn:hover{background:rgba(255,61,61,.1)}
#profiles-empty{font-family:var(--mono);font-size:.7rem;color:var(--dim);text-align:center;padding:20px}

/* Recommendations */
#recommendations{background:var(--panel);border:1px solid var(--border);border-radius:4px;padding:22px}
.rec-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:16px;flex-wrap:wrap;gap:12px}
.rec-title{font-family:var(--mono);font-size:.62rem;letter-spacing:3px;color:var(--dim);text-transform:uppercase;display:inline-block}
#download-log-btn{font-family:var(--mono);font-size:.62rem;letter-spacing:2px;padding:6px 14px;border:1px solid var(--dim);border-radius:3px;background:transparent;color:var(--dim);cursor:pointer;transition:all .2s;text-decoration:none;display:inline-block}
#download-log-btn:hover{border-color:var(--accent);color:var(--accent);background:rgba(0,229,255,.05)}
#download-log-btn.urgent{border-color:var(--amber);color:var(--amber);background:rgba(255,179,0,.05);animation:subtlepulse 2s ease-in-out infinite}
@keyframes subtlepulse{0%,100%{box-shadow:0 0 0 0 rgba(255,179,0,0)}50%{box-shadow:0 0 0 4px rgba(255,179,0,.15)}}
.rec-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));gap:12px}
.rec-card{border-radius:4px;padding:16px;border:1px solid}
.rec-card.severity-info{border-color:rgba(0,229,255,.2);background:rgba(0,229,255,.04)}
.rec-card.severity-warn{border-color:rgba(255,179,0,.3);background:rgba(255,179,0,.05)}
.rec-card.severity-critical{border-color:rgba(255,61,61,.35);background:rgba(255,61,61,.06)}
.rec-card.severity-good{border-color:rgba(0,255,136,.2);background:rgba(0,255,136,.04)}
.rec-icon{font-size:1.2rem;margin-bottom:7px;display:block}
.rec-heading{font-weight:700;font-size:.83rem;margin-bottom:5px}
.rec-card.severity-info .rec-heading{color:var(--accent)}
.rec-card.severity-warn .rec-heading{color:var(--amber)}
.rec-card.severity-critical .rec-heading{color:var(--red)}
.rec-card.severity-good .rec-heading{color:var(--green)}
.rec-body{font-size:.76rem;line-height:1.6;color:var(--text);opacity:.85}
.rec-steps{list-style:none;margin-top:7px}
.rec-steps li{font-size:.73rem;opacity:.8;padding:3px 0 3px 14px;position:relative;line-height:1.5}
.rec-steps li::before{content:'>';position:absolute;left:0;color:var(--dim)}

/* Settings modal */
#settings-overlay{position:fixed;inset:0;background:rgba(0,0,0,.7);z-index:300;display:none;align-items:center;justify-content:center}
#settings-overlay.open{display:flex}
#settings-modal{background:#0a1828;border:1px solid var(--border);border-radius:6px;padding:28px;width:380px;max-width:90vw;position:relative;box-shadow:0 20px 60px rgba(0,0,0,.8)}
.modal-title{font-family:var(--mono);font-size:.7rem;letter-spacing:3px;color:var(--accent);margin-bottom:22px;text-transform:uppercase}
.modal-close{position:absolute;top:16px;right:16px;background:none;border:none;color:var(--dim);cursor:pointer;font-size:1.1rem;line-height:1;transition:color .2s}
.modal-close:hover{color:var(--text)}
.setting-row{margin-bottom:18px}
.setting-label{font-family:var(--mono);font-size:.62rem;letter-spacing:2px;color:var(--dim);text-transform:uppercase;display:flex;justify-content:space-between;margin-bottom:8px}
.setting-label span{color:var(--accent)}
.setting-range{width:100%;accent-color:var(--accent);cursor:pointer}
.modal-actions{display:flex;gap:10px;margin-top:24px}
.btn-save{flex:1;font-family:var(--mono);font-size:.65rem;letter-spacing:2px;padding:9px;border:1px solid var(--accent);border-radius:3px;background:rgba(0,229,255,.08);color:var(--accent);cursor:pointer;transition:all .2s}
.btn-save:hover{background:rgba(0,229,255,.18)}
.btn-cancel{font-family:var(--mono);font-size:.65rem;letter-spacing:2px;padding:9px 16px;border:1px solid var(--border);border-radius:3px;background:transparent;color:var(--dim);cursor:pointer;transition:all .2s}
.btn-cancel:hover{border-color:var(--dim);color:var(--text)}
.notif-toggle-row{display:flex;align-items:center;justify-content:space-between;margin-top:6px}
.notif-toggle-label{font-family:var(--mono);font-size:.62rem;letter-spacing:2px;color:var(--dim);text-transform:uppercase}
#notif-enable-btn{font-family:var(--mono);font-size:.6rem;padding:5px 12px;border:1px solid var(--border);border-radius:3px;background:transparent;color:var(--dim);cursor:pointer;transition:all .2s}
#notif-enable-btn:hover{border-color:var(--accent);color:var(--accent)}
#notif-enable-btn.granted{border-color:var(--green);color:var(--green)}

/* Footer */
footer{border-top:1px solid var(--border);padding:18px 32px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px}
.footer-left{font-family:var(--mono);font-size:.58rem;letter-spacing:2px;color:var(--border)}
.footer-powered{display:flex;align-items:center;gap:14px}
.powered-label{font-family:var(--mono);font-size:.56rem;letter-spacing:2px;color:#1a2a40;text-transform:uppercase}
.powered-badges{display:flex;gap:8px;flex-wrap:wrap}
.powered-badge{font-family:var(--mono);font-size:.58rem;letter-spacing:1px;padding:3px 9px;border:1px solid #1a2a40;border-radius:2px;color:#1e3050;transition:all .2s}
.powered-badge:hover{border-color:var(--dim);color:var(--dim)}

/* Pulse dot */
.live-dot{display:inline-block;width:6px;height:6px;border-radius:50%;background:var(--green);box-shadow:0 0 8px var(--green);animation:pulse 2s ease-in-out infinite;vertical-align:middle;margin-right:6px}
@keyframes pulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.4;transform:scale(.6)}}

/* Outage badge */
.outage-badge{display:inline-block;font-family:var(--mono);font-size:.62rem;letter-spacing:2px;padding:4px 10px;border-radius:3px;margin-left:12px;vertical-align:middle}
.outage-local{color:var(--amber);border:1px solid var(--amber);background:rgba(255,179,0,.08)}
.outage-isp{color:var(--red);border:1px solid var(--red);background:rgba(255,61,61,.08)}
.outage-widespread{color:var(--red);border:1px solid var(--red);background:rgba(255,61,61,.12);animation:blink .8s step-end infinite}
</style>
</head>
<body>

<header>
  <div class="logo">NET<span>-</span>PULSE</div>
  <div class="hdr-center">
    <div class="uptime-mini" data-tip="Connection uptime for this session. Green means healthy. Updates every 30 seconds from your local database.">
      <div>SESSION UPTIME</div>
      <strong id="h-uptime-pct">--.-</strong>%
      <span id="h-uptime-since" style="font-size:.6rem;display:block;margin-top:2px"></span>
    </div>
  </div>
  <div class="hdr-right">
    <div id="clock">--:--:--</div>
    <div class="bell-wrap" onclick="toggleNotifPanel()" data-tip="Alert inbox - shows threshold breach notifications">
      <span class="bell-icon">&#9881;&#65039;</span>
      <span class="bell-badge" id="bell-badge">0</span>
      <div id="notif-panel">
        <div class="notif-header">
          <span>ALERTS</span>
          <button class="notif-clear" onclick="clearNotifs(event)">CLEAR ALL</button>
        </div>
        <div id="notif-list"><div class="notif-empty">No alerts yet.</div></div>
      </div>
    </div>
    <button class="gear-btn" onclick="openSettings()" data-tip="Configure alert thresholds and notification preferences">&#9965;</button>
    <div id="status-badge" class="badge-NO\ SIGNAL" data-tip="Overall connection quality: EXCELLENT / GOOD / FAIR / POOR / CRITICAL. Updates every 3 seconds.">CONNECTING</div>
  </div>
</header>

<div id="isp-bar">
  <div class="isp-item" data-tip="Your public IP address - visible to all websites you visit. Not your local network IP.">
    <span class="isp-label">IP</span><span class="isp-value" id="isp-ip">Fetching...</span>
  </div>
  <div class="isp-item" data-tip="Your Internet Service Provider - the company supplying your connection.">
    <span class="isp-label">ISP</span><span class="isp-value" id="isp-name">--</span>
  </div>
  <div class="isp-item" data-tip="Approximate location based on your public IP address. Visible to any website you visit.">
    <span class="isp-label">Location</span><span class="isp-value" id="isp-loc">--</span>
  </div>
  <div class="isp-item" data-tip="Timezone detected from your IP address.">
    <span class="isp-label">TZ</span><span class="isp-value" id="isp-tz">--</span>
  </div>
</div>

<main>

  <!-- Cards -->
  <div class="cards">
    <div class="card" data-tip="Average round-trip ping to 3 servers. Under 50ms is excellent. Over 150ms will feel noticeable in calls and gaming.">
      <div class="card-label">Latency (avg)</div>
      <div class="card-value" id="v-ping">--</div>
      <div class="card-unit">MS</div>
      <div class="card-sub" id="v-ping-range">min/max: --/--</div>
    </div>
    <div class="card" data-tip="Percentage of ping packets that never arrived. 0% is perfect. Above 5% causes stuttering. Above 15% = serious problem.">
      <div class="card-label">Packet Loss</div>
      <div class="card-value" id="v-loss">--</div>
      <div class="card-unit">%</div>
    </div>
    <div class="card" data-tip="How much your ping varies. Low jitter = stable. High jitter = choppy calls even when average ping looks OK.">
      <div class="card-label">Jitter</div>
      <div class="card-value" id="v-jitter">--</div>
      <div class="card-unit">MS</div>
    </div>
    <div class="card" data-tip="Time to resolve a domain name (like a phone book lookup). Slow DNS makes every new page feel slow before it even starts loading.">
      <div class="card-label">DNS Resolve</div>
      <div class="card-value" id="v-dns">--</div>
      <div class="card-unit">MS</div>
    </div>
    <div class="card" data-tip="How long real websites take to respond. High values = slow browsing even when ping is fine.">
      <div class="card-label">HTTP Resp.</div>
      <div class="card-value" id="v-http">--</div>
      <div class="card-unit">MS</div>
    </div>
    <div class="card" data-tip="Signal grade derived from latency and packet loss combined: EXCELLENT / GOOD / FAIR / POOR / CRITICAL.">
      <div class="card-label">Signal</div>
      <div class="card-value" id="v-quality" style="font-size:1rem;margin-top:6px">--</div>
      <div class="card-unit" style="margin-top:8px"><span class="live-dot"></span>LIVE</div>
    </div>
    <div class="card" id="uptime-card" data-tip="Connection uptime this session and all-time. Time since last degradation event. Calculated from your local database.">
      <div class="card-label">Session Uptime</div>
      <div class="card-value val-good" id="v-uptime-pct">--</div>
      <div class="card-unit">%</div>
      <div class="card-sub" id="v-last-degraded">No issues this session</div>
    </div>
  </div>

  <!-- Chart section with tabs -->
  <div class="chart-section">
    <div class="chart-tabs">
      <button class="chart-tab active" onclick="switchTab('live',this)" data-tip="Live scrolling charts updated every 3 seconds">LIVE</button>
      <button class="chart-tab" onclick="switchTab('24h',this)" data-tip="Hourly averages for the last 24 hours, loaded from your local database">24H HISTORY</button>
      <button class="chart-tab" onclick="switchTab('7d',this)" data-tip="Daily averages for the last 7 days, loaded from your local database">7-DAY HISTORY</button>
    </div>

    <div class="chart-pane active" id="tab-live">
      <div class="chart-pane-inner">
        <div class="chart-sub-panel">
          <div class="chart-title" data-tip="How latency has changed over the last 6 minutes. Spikes indicate temporary slowdowns.">Latency History (ms)</div>
          <div class="chart-wrap"><canvas id="latency-chart"></canvas></div>
        </div>
        <div class="chart-sub-panel">
          <div class="chart-title" data-tip="Packet loss over time. Should stay at 0%. Any value above 0% means data is not arriving.">Packet Loss (%)</div>
          <div class="chart-wrap"><canvas id="loss-chart"></canvas></div>
        </div>
      </div>
    </div>

    <div class="chart-pane" id="tab-24h">
      <div class="chart-pane-inner">
        <div class="chart-sub-panel">
          <div class="chart-title" data-tip="Average latency per hour over the last 24 hours. Reveals time-of-day patterns like evening congestion.">24h Latency (ms, hourly avg)</div>
          <div class="chart-wrap-tall"><canvas id="hist24-ping"></canvas></div>
          <div class="history-note" id="hist24-note">Click tab to load data</div>
        </div>
        <div class="chart-sub-panel">
          <div class="chart-title" data-tip="Average packet loss per hour over the last 24 hours.">24h Packet Loss (%)</div>
          <div class="chart-wrap-tall"><canvas id="hist24-loss"></canvas></div>
        </div>
      </div>
    </div>

    <div class="chart-pane" id="tab-7d">
      <div style="padding:0">
        <div class="chart-title" data-tip="Daily average latency and packet loss over 7 days. Helps identify which days had poor connection quality.">7-Day Overview</div>
        <div class="chart-wrap-tall"><canvas id="hist7d"></canvas></div>
        <div class="history-note" id="hist7d-note">Click tab to load data</div>
      </div>
    </div>
  </div>

  <!-- Speed test -->
  <div id="speed-panel">
    <div class="speed-header">
      <div class="speed-title" data-tip="Measures real download and upload speeds using Cloudflare's servers. Takes 20-30 seconds. Does not affect live monitoring.">Speed Test</div>
      <button id="run-speedtest-btn" onclick="startSpeedTest()" data-tip="Downloads 10 MB and uploads 5 MB to measure your actual speeds">RUN SPEED TEST</button>
    </div>
    <div class="speed-results">
      <div class="speed-box" id="dl-box">
        <div class="speed-box-icon">&#11015;</div>
        <div class="speed-box-label" data-tip="How fast data comes to you. Streaming, browsing, and updates all use download.">Download Speed</div>
        <div class="speed-box-value" id="dl-val">--</div>
        <div class="speed-box-unit">Mbps</div>
        <div class="speed-box-context" id="dl-ctx"></div>
      </div>
      <div class="speed-box" id="ul-box">
        <div class="speed-box-icon">&#11014;</div>
        <div class="speed-box-label" data-tip="How fast data goes from you to the internet. Video calls, file sharing, and cloud backups use upload.">Upload Speed</div>
        <div class="speed-box-value" id="ul-val">--</div>
        <div class="speed-box-unit">Mbps</div>
        <div class="speed-box-context" id="ul-ctx"></div>
      </div>
    </div>
    <div class="progress-wrap"><div class="progress-bar" id="speed-progress"></div></div>
    <div id="speed-status">Press Run Speed Test to measure your download and upload speeds.</div>
  </div>

  <!-- Bottom grid: per-host + event log -->
  <div class="bottom-grid">
    <div class="panel">
      <div class="panel-title" data-tip="Individual ping to each test server. If one is red but others are green, that server has its own issue. If all are red, your connection is the problem.">Per-Host Status</div>
      <div id="host-rows"></div>
    </div>
    <div class="panel">
      <div class="panel-title" data-tip="Live log of quality changes and anomalies this session.">Event Log</div>
      <ul id="log-list"></ul>
    </div>
  </div>

  <!-- Traceroute -->
  <div id="traceroute-panel">
    <div class="tr-header">
      <div class="tr-title" data-tip="Traces the route your data takes to a destination, showing every hop and its latency. Identifies exactly where a slowdown is occurring: your router, your ISP, or further out.">Route Tracer</div>
      <div class="tr-controls">
        <input class="tr-target-input" id="tr-target" value="8.8.8.8" placeholder="IP or hostname"
               data-tip="Enter any IP address or hostname to trace the route to that destination">
        <button id="run-traceroute-btn" onclick="startTraceroute()"
                data-tip="Traces up to 20 hops. Takes 10-40 seconds depending on network conditions.">TRACE ROUTE</button>
      </div>
    </div>
    <div id="traceroute-result">
      <div style="font-family:var(--mono);font-size:.7rem;color:var(--dim);padding:10px 0">Press Trace Route to map the path your data takes across the internet.</div>
    </div>
    <div id="tr-status"></div>
  </div>

  <!-- Profiles -->
  <div id="profiles-panel">
    <div class="prof-header">
      <div class="prof-title" data-tip="Save named snapshots of your current connection stats. Compare different networks, locations, or times of day side-by-side.">Connection Profiles</div>
      <div class="prof-save-area">
        <input class="prof-name-input" id="prof-name" placeholder="Profile name (e.g. Office WiFi)"
               data-tip="Give this profile a name that describes the connection you are currently using">
        <button id="save-profile-btn" onclick="saveProfile()"
                data-tip="Saves the last 5 minutes of readings as a named profile for comparison">Save Profile</button>
      </div>
    </div>
    <div id="profiles-list"><div id="profiles-empty">No profiles saved yet. Enter a name above and press Save Profile.</div></div>
  </div>

  <!-- Recommendations -->
  <div id="recommendations">
    <div class="rec-header">
      <div>
        <span class="rec-title" data-tip="Automatically generated advice based on your current metrics. Updates in real time.">Recommendations</span>
        <span id="outage-badge-el"></span>
      </div>
      <a href="/download-log" id="download-log-btn" download
         data-tip="Download a full timestamped log. Share with your ISP when reporting persistent problems.">Download Log</a>
    </div>
    <div class="rec-grid" id="rec-grid">
      <div class="rec-card severity-info">
        <span class="rec-icon">&#8987;</span>
        <div class="rec-heading">Waiting for data</div>
        <div class="rec-body">Recommendations appear once the monitor has collected a few readings.</div>
      </div>
    </div>
  </div>

</main>

<footer>
  <div class="footer-left">NET-PULSE &middot; REFRESHES EVERY 3s &middot; ALL DATA STAYS ON THIS MACHINE</div>
  <div class="footer-powered">
    <span class="powered-label">Powered by</span>
    <div class="powered-badges">
      <span class="powered-badge" data-tip="Python web framework serving this dashboard locally.">Python + Flask</span>
      <span class="powered-badge" data-tip="Real-time chart rendering for latency and packet loss graphs.">Chart.js</span>
      <span class="powered-badge" data-tip="Local SQLite database storing your connection history.">SQLite</span>
      <span class="powered-badge" data-tip="ISP name, location, and public IP lookup.">ipapi.co</span>
      <span class="powered-badge" data-tip="Download and upload speed test infrastructure.">Cloudflare Speed</span>
    </div>
  </div>
</footer>

<!-- Settings modal -->
<div id="settings-overlay" onclick="settingsOverlayClick(event)">
  <div id="settings-modal">
    <button class="modal-close" onclick="closeSettings()">&#x2715;</button>
    <div class="modal-title">Alert Thresholds</div>

    <div class="setting-row">
      <div class="setting-label" data-tip="Fire an alert when average latency exceeds this value.">
        Latency (ms) <span id="lbl-latency">150</span>
      </div>
      <input type="range" class="setting-range" id="rng-latency" min="50" max="500" step="10" value="150"
             oninput="document.getElementById('lbl-latency').textContent=this.value">
    </div>
    <div class="setting-row">
      <div class="setting-label" data-tip="Fire an alert when packet loss exceeds this percentage.">
        Packet Loss (%) <span id="lbl-loss">5</span>
      </div>
      <input type="range" class="setting-range" id="rng-loss" min="1" max="50" step="1" value="5"
             oninput="document.getElementById('lbl-loss').textContent=this.value">
    </div>
    <div class="setting-row">
      <div class="setting-label" data-tip="Fire an alert when jitter exceeds this value.">
        Jitter (ms) <span id="lbl-jitter">50</span>
      </div>
      <input type="range" class="setting-range" id="rng-jitter" min="10" max="200" step="5" value="50"
             oninput="document.getElementById('lbl-jitter').textContent=this.value">
    </div>
    <div class="setting-row">
      <div class="setting-label" data-tip="Fire an alert when DNS resolution time exceeds this value.">
        DNS Resolve (ms) <span id="lbl-dns">300</span>
      </div>
      <input type="range" class="setting-range" id="rng-dns" min="50" max="1000" step="25" value="300"
             oninput="document.getElementById('lbl-dns').textContent=this.value">
    </div>

    <div class="setting-row" style="margin-top:20px">
      <div class="notif-toggle-row">
        <span class="notif-toggle-label" data-tip="Allow NET-PULSE to send browser desktop notifications when thresholds are crossed.">Browser Notifications</span>
        <button id="notif-enable-btn" onclick="requestNotifPermission()">Enable</button>
      </div>
    </div>

    <div class="modal-actions">
      <button class="btn-cancel" onclick="closeSettings()">Cancel</button>
      <button class="btn-save" onclick="saveSettings()">Save Thresholds</button>
    </div>
  </div>
</div>

<script>
// ── Constants ─────────────────────────────────────────────────────────────────
const ACCENT='#00e5ff', GREEN='#00ff88', AMBER='#ffb300', RED='#ff3d3d', DIM='#1a2a40';

// ── Chart defaults ────────────────────────────────────────────────────────────
const CD = {
  responsive:true, maintainAspectRatio:false,
  animation:{duration:400},
  interaction:{intersect:false,mode:'index'},
  plugins:{legend:{display:false}, tooltip:{
    backgroundColor:'#0d1520',borderColor:'#1a2a40',borderWidth:1,
    titleColor:'#3a5070',bodyColor:'#c8dff0',
    titleFont:{family:'Share Tech Mono',size:10},
    bodyFont:{family:'Share Tech Mono',size:11}
  }},
  scales:{x:{display:false},y:{
    grid:{color:DIM,lineWidth:.5},
    ticks:{color:'#2a4a6a',font:{family:'Share Tech Mono',size:9},maxTicksLimit:5},
    border:{color:DIM}
  }}
};

function ds(color,fill=true){
  return{data:[],borderColor:color,borderWidth:1.5,pointRadius:0,tension:.3,
    fill:fill?'origin':false,
    backgroundColor:fill?color.replace(')',',.08)').replace('rgb','rgba'):'transparent'};
}

// Live charts
const latencyChart = new Chart(document.getElementById('latency-chart').getContext('2d'),{
  type:'line',
  data:{labels:[],datasets:[
    {...ds(ACCENT),label:'Avg'},
    {...ds(GREEN,false),label:'Min',borderWidth:1,borderDash:[3,3]},
    {...ds(RED,false),label:'Max',borderWidth:1,borderDash:[3,3]}
  ]},
  options:{...CD,scales:{...CD.scales,y:{...CD.scales.y,min:0,suggestedMax:150,
    title:{display:true,text:'ms',color:'#2a4a6a',font:{family:'Share Tech Mono',size:9}}
  }},plugins:{...CD.plugins,legend:{display:true,position:'top',
    labels:{color:'#3a5070',font:{family:'Share Tech Mono',size:9},boxWidth:10,padding:14}
  }}}
});
const lossChart = new Chart(document.getElementById('loss-chart').getContext('2d'),{
  type:'line',
  data:{labels:[],datasets:[{...ds(AMBER),label:'Loss%'}]},
  options:{...CD,scales:{...CD.scales,y:{...CD.scales.y,min:0,max:100}}}
});

// History chart instances (created on first tab click)
let hist24PingChart=null, hist24LossChart=null, hist7dChart=null;
let hist24Loaded=false, hist7dLoaded=false;

function pushData(chart,labels,...datasets){
  chart.data.labels=labels;
  datasets.forEach((d,i)=>{chart.data.datasets[i].data=d;});
  chart.update('active');
}

// ── Tab switching ─────────────────────────────────────────────────────────────
function switchTab(id,btn){
  document.querySelectorAll('.chart-pane').forEach(p=>p.classList.remove('active'));
  document.querySelectorAll('.chart-tab').forEach(b=>b.classList.remove('active'));
  document.getElementById('tab-'+id).classList.add('active');
  btn.classList.add('active');
  if(id==='24h' && !hist24Loaded) loadHistory24();
  if(id==='7d'  && !hist7dLoaded)  loadHistory7d();
}

async function loadHistory24(){
  document.getElementById('hist24-note').textContent='Loading...';
  try{
    const d=await(await fetch('/db-summary?period=24h')).json();
    if(!d.length){document.getElementById('hist24-note').textContent='Not enough data yet. Keep the monitor running.';return;}
    document.getElementById('hist24-note').textContent=d.length+' hourly buckets';
    const labels=d.map(r=>r.bucket.slice(11,16));
    if(!hist24PingChart){
      hist24PingChart=new Chart(document.getElementById('hist24-ping').getContext('2d'),{
        type:'bar',data:{labels,datasets:[
          {data:d.map(r=>r.ping),backgroundColor:'rgba(0,229,255,.3)',borderColor:ACCENT,borderWidth:1,label:'Avg Ping'}
        ]},options:{...CD,scales:{...CD.scales,y:{...CD.scales.y,min:0,
          title:{display:true,text:'ms',color:'#2a4a6a',font:{family:'Share Tech Mono',size:9}}
        }}}
      });
      hist24LossChart=new Chart(document.getElementById('hist24-loss').getContext('2d'),{
        type:'bar',data:{labels,datasets:[
          {data:d.map(r=>r.loss),backgroundColor:'rgba(255,179,0,.3)',borderColor:AMBER,borderWidth:1,label:'Loss%'}
        ]},options:{...CD,scales:{...CD.scales,y:{...CD.scales.y,min:0,max:100}}}
      });
    } else {
      pushData(hist24PingChart,labels,d.map(r=>r.ping));
      pushData(hist24LossChart,labels,d.map(r=>r.loss));
    }
    hist24Loaded=true;
  }catch(e){document.getElementById('hist24-note').textContent='Error loading history.';}
}

async function loadHistory7d(){
  document.getElementById('hist7d-note').textContent='Loading...';
  try{
    const d=await(await fetch('/db-summary?period=7d')).json();
    if(!d.length){document.getElementById('hist7d-note').textContent='Not enough data yet. Keep the monitor running.';return;}
    document.getElementById('hist7d-note').textContent=d.length+' day(s) of data';
    const labels=d.map(r=>r.bucket.slice(5));
    if(!hist7dChart){
      hist7dChart=new Chart(document.getElementById('hist7d').getContext('2d'),{
        type:'bar',
        data:{labels,datasets:[
          {data:d.map(r=>r.ping),backgroundColor:'rgba(0,229,255,.25)',borderColor:ACCENT,borderWidth:1,label:'Avg Ping (ms)',yAxisID:'y'},
          {data:d.map(r=>r.loss),backgroundColor:'rgba(255,179,0,.35)',borderColor:AMBER,borderWidth:1,label:'Avg Loss (%)',yAxisID:'y2'}
        ]},
        options:{...CD,scales:{
          x:{...CD.scales.x,display:true,ticks:{color:'#2a4a6a',font:{family:'Share Tech Mono',size:9}}},
          y:{...CD.scales.y,position:'left',title:{display:true,text:'Ping ms',color:'#2a4a6a',font:{family:'Share Tech Mono',size:9}}},
          y2:{type:'linear',position:'right',min:0,max:100,grid:{drawOnChartArea:false},
              ticks:{color:'#3a3020',font:{family:'Share Tech Mono',size:9},maxTicksLimit:5},
              title:{display:true,text:'Loss %',color:'#3a3020',font:{family:'Share Tech Mono',size:9}}}
        },plugins:{...CD.plugins,legend:{display:true,position:'top',
          labels:{color:'#3a5070',font:{family:'Share Tech Mono',size:9},boxWidth:10,padding:14}}}}
      });
    } else {
      hist7dChart.data.labels=labels;
      hist7dChart.data.datasets[0].data=d.map(r=>r.ping);
      hist7dChart.data.datasets[1].data=d.map(r=>r.loss);
      hist7dChart.update('active');
    }
    hist7dLoaded=true;
  }catch(e){document.getElementById('hist7d-note').textContent='Error loading history.';}
}

// ── Helpers ───────────────────────────────────────────────────────────────────
function fmtMs(v){return v==null?'--':Math.round(v).toString()}
function pingCls(v){if(v==null)return'';return v<40?'val-good':v<100?'val-ok':v<200?'val-warn':'val-bad'}
function lossCls(v){if(v==null)return'';return v===0?'val-good':v<5?'val-ok':v<15?'val-warn':'val-bad'}
function dnsCls(v){if(v==null)return'';return v<50?'val-good':v<150?'val-ok':v<400?'val-warn':'val-bad'}
function httpCls(v){if(v==null)return'';return v<300?'val-good':v<800?'val-ok':v<2000?'val-warn':'val-bad'}
function setCard(id,val,cls){const e=document.getElementById(id);e.textContent=val;e.className='card-value '+cls}

function speedCtx(mbps,type){
  if(mbps==null)return'';
  if(type==='dl'){
    if(mbps>=100)return'Excellent - 4K streaming, no issues';
    if(mbps>=25) return'Good - HD streaming, video calls fine';
    if(mbps>=10) return'Fair - HD OK, 4K may buffer';
    if(mbps>=5)  return'Slow - SD only, calls may struggle';
    return'Very slow - basic browsing only';
  }else{
    if(mbps>=20)return'Excellent - multi-person video calls fine';
    if(mbps>=10)return'Good - HD video calls fine';
    if(mbps>=5) return'Fair - single video call OK';
    if(mbps>=2) return'Slow - calls may struggle';
    return'Very slow - may affect all uploads';
  }
}

function timeSince(isoStr){
  if(!isoStr)return null;
  const diff=Math.floor((Date.now()-new Date(isoStr).getTime())/1000);
  if(diff<60)return diff+'s ago';
  if(diff<3600)return Math.floor(diff/60)+'m ago';
  return Math.floor(diff/3600)+'h '+Math.floor((diff%3600)/60)+'m ago';
}

// ── Settings ──────────────────────────────────────────────────────────────────
let thresholds={thresh_latency:150,thresh_loss:5,thresh_jitter:50,thresh_dns:300};

async function loadSettings(){
  try{
    const d=await(await fetch('/api/settings')).json();
    thresholds=d;
    document.getElementById('rng-latency').value=d.thresh_latency||150;
    document.getElementById('rng-loss').value=d.thresh_loss||5;
    document.getElementById('rng-jitter').value=d.thresh_jitter||50;
    document.getElementById('rng-dns').value=d.thresh_dns||300;
    document.getElementById('lbl-latency').textContent=d.thresh_latency||150;
    document.getElementById('lbl-loss').textContent=d.thresh_loss||5;
    document.getElementById('lbl-jitter').textContent=d.thresh_jitter||50;
    document.getElementById('lbl-dns').textContent=d.thresh_dns||300;
  }catch(e){}
  updateNotifBtn();
}

async function saveSettings(){
  const data={
    thresh_latency:document.getElementById('rng-latency').value,
    thresh_loss:document.getElementById('rng-loss').value,
    thresh_jitter:document.getElementById('rng-jitter').value,
    thresh_dns:document.getElementById('rng-dns').value
  };
  await fetch('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
  thresholds=data;
  closeSettings();
  addLog('Alert thresholds updated','good');
}

function openSettings(){document.getElementById('settings-overlay').classList.add('open')}
function closeSettings(){document.getElementById('settings-overlay').classList.remove('open')}
function settingsOverlayClick(e){if(e.target===e.currentTarget)closeSettings()}

// ── Notifications ─────────────────────────────────────────────────────────────
let notifCount=0;
const notifStore=[];

function updateNotifBtn(){
  const btn=document.getElementById('notif-enable-btn');
  if(Notification.permission==='granted'){btn.textContent='Enabled';btn.classList.add('granted')}
  else{btn.textContent='Enable';btn.classList.remove('granted')}
}

async function requestNotifPermission(){
  const p=await Notification.requestPermission();
  updateNotifBtn();
  if(p==='granted')addLog('Browser notifications enabled','good');
}

function fireAlert(msg,level){
  const ts=new Date().toLocaleTimeString('en-GB');
  notifStore.unshift({ts,msg,level});
  if(notifStore.length>30)notifStore.pop();
  notifCount++;
  const badge=document.getElementById('bell-badge');
  badge.style.display='block';
  badge.textContent=notifCount>9?'9+':notifCount;
  renderNotifPanel();
  if(Notification.permission==='granted'){
    new Notification('NET-PULSE Alert',{body:msg,icon:'data:image/svg+xml,<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><text y=".9em" font-size="90">&#128268;</text></svg>'});
  }
}

function renderNotifPanel(){
  const list=document.getElementById('notif-list');
  if(!notifStore.length){list.innerHTML='<div class="notif-empty">No alerts yet.</div>';return;}
  list.innerHTML=notifStore.map(n=>`
    <div class="notif-item ni-${n.level}">
      <span class="ni-time">${n.ts}</span>
      <span class="ni-msg">${n.msg}</span>
    </div>`).join('');
}

function toggleNotifPanel(){
  const p=document.getElementById('notif-panel');
  p.style.display=p.style.display==='block'?'none':'block';
}

function clearNotifs(e){
  e.stopPropagation();
  notifStore.length=0; notifCount=0;
  document.getElementById('bell-badge').style.display='none';
  renderNotifPanel();
}

document.addEventListener('click',e=>{
  if(!e.target.closest('.bell-wrap'))document.getElementById('notif-panel').style.display='none';
});

// ── Threshold checking ────────────────────────────────────────────────────────
let prevAlertState={};
function checkThresholds(d){
  const checks=[
    {key:'ping',  val:d.ping_avg,    thr:+thresholds.thresh_latency, msg:`High latency: ${Math.round(d.ping_avg||0)} ms`, lvl:'warn'},
    {key:'loss',  val:d.packet_loss, thr:+thresholds.thresh_loss,    msg:`Packet loss: ${(d.packet_loss||0).toFixed(1)}%`, lvl:'crit'},
    {key:'jitter',val:d.jitter,      thr:+thresholds.thresh_jitter,  msg:`High jitter: ${Math.round(d.jitter||0)} ms`, lvl:'warn'},
    {key:'dns',   val:d.dns_time,    thr:+thresholds.thresh_dns,     msg:`Slow DNS: ${Math.round(d.dns_time||0)} ms`, lvl:'warn'},
  ];
  checks.forEach(c=>{
    if(c.val!=null && c.val>c.thr && !prevAlertState[c.key]){
      fireAlert(c.msg,c.lvl);
      prevAlertState[c.key]=true;
    } else if(c.val!=null && c.val<=c.thr){
      prevAlertState[c.key]=false;
    }
  });
}

// ── ISP info ──────────────────────────────────────────────────────────────────
async function loadISP(){
  try{
    const d=await(await fetch('/isp-info')).json();
    document.getElementById('isp-ip').textContent=d.ip||'--';
    document.getElementById('isp-name').textContent=d.isp||'--';
    const loc=[d.city,d.region,d.country].filter(Boolean).join(', ');
    document.getElementById('isp-loc').textContent=loc||'--';
    document.getElementById('isp-tz').textContent=d.timezone||'--';
  }catch(e){}
}

// ── Speed test ────────────────────────────────────────────────────────────────
let speedRunning=false;
async function startSpeedTest(){
  if(speedRunning)return;
  speedRunning=true;
  const btn=document.getElementById('run-speedtest-btn');
  const st=document.getElementById('speed-status');
  const prog=document.getElementById('speed-progress');
  btn.disabled=true; btn.textContent='TESTING...';
  document.getElementById('dl-val').textContent='--';
  document.getElementById('ul-val').textContent='--';
  document.getElementById('dl-ctx').textContent='';
  document.getElementById('ul-ctx').textContent='';
  document.getElementById('dl-box').classList.add('active');
  prog.style.width='0%';
  st.textContent='Measuring download speed (10 MB)...';
  let p=0;
  const tick=setInterval(()=>{p=Math.min(p+1.1,48);prog.style.width=p+'%';},400);
  try{
    const res=await(await fetch('/speedtest',{method:'POST'})).json();
    clearInterval(tick); prog.style.width='100%';
    if(res.download_mbps!=null){
      document.getElementById('dl-val').textContent=res.download_mbps.toFixed(1);
      document.getElementById('dl-ctx').textContent=speedCtx(res.download_mbps,'dl');
    }else{document.getElementById('dl-val').textContent='ERR';}
    if(res.upload_mbps!=null){
      document.getElementById('ul-val').textContent=res.upload_mbps.toFixed(1);
      document.getElementById('ul-ctx').textContent=speedCtx(res.upload_mbps,'ul');
    }else{document.getElementById('ul-val').textContent='ERR';}
    document.getElementById('dl-box').classList.remove('active');
    document.getElementById('ul-box').classList.remove('active');
    st.textContent=(res.error?'Partial: '+res.error:'Test complete')+' - '+new Date().toLocaleTimeString('en-GB');
  }catch(e){clearInterval(tick);st.textContent='Speed test failed.';prog.style.width='0%';}
  btn.disabled=false; btn.textContent='RUN SPEED TEST'; speedRunning=false;
}

// ── Uptime card ───────────────────────────────────────────────────────────────
function updateUptimeUI(uptime){
  if(!uptime)return;
  const pct=uptime.session_pct;
  const el=document.getElementById('v-uptime-pct');
  el.textContent=pct.toFixed(1);
  el.className='card-value '+(pct>=98?'val-good':pct>=90?'val-ok':pct>=70?'val-warn':'val-bad');
  document.getElementById('h-uptime-pct').textContent=pct.toFixed(1);
  const ld=uptime.last_degraded;
  const since=ld?'Last issue: '+timeSince(ld):'No issues this session';
  document.getElementById('v-last-degraded').textContent=since;
  document.getElementById('h-uptime-since').textContent=
    uptime.alltime_pct?'All-time: '+uptime.alltime_pct+'%':'';
}

// ── Outage badge ──────────────────────────────────────────────────────────────
function updateOutageBadge(scope){
  const el=document.getElementById('outage-badge-el');
  if(!scope){el.innerHTML='';return;}
  const cls={'local':'outage-local','isp':'outage-isp','widespread':'outage-widespread'}[scope]||'';
  const txt={'local':'LOCAL ISSUE','isp':'ISP ROUTING ISSUE','widespread':'WIDESPREAD OUTAGE'}[scope]||scope;
  el.innerHTML=`<span class="outage-badge ${cls}">${txt}</span>`;
}

// ── Traceroute ────────────────────────────────────────────────────────────────
async function startTraceroute(){
  const target=document.getElementById('tr-target').value.trim()||'8.8.8.8';
  const btn=document.getElementById('run-traceroute-btn');
  const st=document.getElementById('tr-status');
  const res=document.getElementById('traceroute-result');
  btn.disabled=true; btn.textContent='TRACING...';
  st.textContent='Tracing route to '+target+' (this may take up to 40 seconds)...';
  res.innerHTML='';
  try{
    const d=await(await fetch('/traceroute',{method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({target})})).json();
    if(d.error && !d.hops.length){
      res.innerHTML='<div style="font-family:var(--mono);font-size:.7rem;color:var(--red);padding:10px 0">Error: '+d.error+'</div>';
    }else{
      renderTraceroute(d);
    }
    st.textContent='Trace complete - '+d.hops.length+' hop(s) to '+target;
  }catch(e){st.textContent='Traceroute failed. Is the host reachable?';}
  btn.disabled=false; btn.textContent='TRACE ROUTE';
}

function renderTraceroute(data){
  const res=document.getElementById('traceroute-result');
  if(!data.hops.length){res.innerHTML='<div style="font-family:var(--mono);font-size:.7rem;color:var(--dim);padding:10px 0">No hops returned. The target may be unreachable.</div>';return;}
  let html='<table class="tr-table"><thead><tr><th>Hop</th><th>Host / IP</th><th>Latency</th><th>Status</th></tr></thead><tbody>';
  data.hops.forEach(h=>{
    let latCls='hop-timeout', latTxt='*', statusTxt='Timeout';
    if(!h.timeout && h.avg_ms!=null){
      latTxt=h.avg_ms+' ms';
      latCls=h.avg_ms<20?'hop-ok':h.avg_ms<80?'hop-ok-med':h.avg_ms<200?'hop-warn':'hop-bad';
      statusTxt=h.avg_ms<20?'Excellent':h.avg_ms<80?'Good':h.avg_ms<200?'Fair':'Slow';
    }
    html+=`<tr>
      <td style="color:var(--dim)">${h.hop}</td>
      <td style="color:var(--text)">${h.host}</td>
      <td class="${latCls}">${latTxt}</td>
      <td style="color:var(--dim);font-size:.65rem">${statusTxt}</td>
    </tr>`;
  });
  html+='</tbody></table>';
  res.innerHTML=html;
}

// ── Profiles ──────────────────────────────────────────────────────────────────
async function loadProfiles(){
  try{
    const profiles=await(await fetch('/profiles')).json();
    renderProfiles(profiles);
  }catch(e){}
}

function renderProfiles(profiles){
  const el=document.getElementById('profiles-list');
  if(!profiles.length){
    el.innerHTML='<div id="profiles-empty">No profiles saved yet. Enter a name above and press Save Profile.</div>';
    return;
  }
  let html='<table class="prof-table"><thead><tr><th>Name</th><th>Saved</th><th>Avg Ping</th><th>Avg Loss</th><th>Jitter</th><th>Samples</th><th></th></tr></thead><tbody>';
  profiles.forEach(p=>{
    const s=p.summary;
    const d=new Date(p.created_at);
    const dateStr=d.toLocaleDateString()+' '+d.toLocaleTimeString('en-GB',{hour:'2-digit',minute:'2-digit'});
    html+=`<tr>
      <td style="color:var(--accent)">${p.name}</td>
      <td style="color:var(--dim);font-size:.65rem">${dateStr}</td>
      <td>${s.avg_ping!=null?s.avg_ping+' ms':'--'}</td>
      <td>${s.avg_loss!=null?s.avg_loss+'%':'--'}</td>
      <td>${s.avg_jitter!=null?s.avg_jitter+' ms':'--'}</td>
      <td style="color:var(--dim)">${s.sample_count||0}</td>
      <td><button class="prof-del-btn" onclick="deleteProfile(${p.id})">Delete</button></td>
    </tr>`;
  });
  html+='</tbody></table>';
  el.innerHTML=html;
}

async function saveProfile(){
  const name=document.getElementById('prof-name').value.trim();
  if(!name){document.getElementById('prof-name').focus();return;}
  const btn=document.getElementById('save-profile-btn');
  btn.textContent='Saving...'; btn.disabled=true;
  try{
    await fetch('/profiles',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name})});
    document.getElementById('prof-name').value='';
    await loadProfiles();
    addLog('Profile saved: '+name,'good');
  }catch(e){addLog('Failed to save profile','bad');}
  btn.textContent='Save Profile'; btn.disabled=false;
}

async function deleteProfile(id){
  try{
    await fetch('/profiles/'+id,{method:'DELETE'});
    await loadProfiles();
  }catch(e){}
}

// ── Event log ─────────────────────────────────────────────────────────────────
let prevQuality=null;
const logList=document.getElementById('log-list');
function addLog(msg,type=''){
  const li=document.createElement('li');
  if(type)li.className='log-'+type;
  const ts=new Date().toLocaleTimeString('en-GB');
  li.innerHTML=`<span class="log-ts">${ts}</span><span class="log-msg">${msg}</span>`;
  logList.prepend(li);
  while(logList.children.length>40)logList.removeChild(logList.lastChild);
}

// ── Host rows ─────────────────────────────────────────────────────────────────
const hostRowsEl=document.getElementById('host-rows'), hostState={};
function updateHosts(hosts){
  for(const[name,data] of Object.entries(hosts)){
    if(!hostState[name]){
      const row=document.createElement('div');
      row.className='host-row';
      row.innerHTML=`<span class="host-name">${name}</span>
        <div class="host-bar-wrap"><div class="host-bar" id="hbar-${name}" style="width:0%"></div></div>
        <span class="host-ping" id="hping-${name}">--</span>
        <span class="host-loss" id="hloss-${name}">--%</span>`;
      hostRowsEl.appendChild(row);
      hostState[name]=true;
    }
    const pingEl=document.getElementById('hping-'+name);
    const lossEl=document.getElementById('hloss-'+name);
    const barEl=document.getElementById('hbar-'+name);
    if(!data){
      pingEl.textContent='TIMEOUT';pingEl.style.color=RED;
      lossEl.textContent='100%';lossEl.style.color=RED;
      barEl.style.width='0%';barEl.style.background=RED;
    }else{
      const ms=Math.round(data.avg),loss=data.loss;
      pingEl.textContent=ms+' ms';
      pingEl.style.color=ms<50?GREEN:ms<150?ACCENT:AMBER;
      lossEl.textContent=loss.toFixed(0)+'%';
      lossEl.style.color=loss===0?GREEN:loss<10?AMBER:RED;
      barEl.style.width=Math.min(100,(ms/300)*100)+'%';
      barEl.style.background=ms<50?GREEN:ms<150?ACCENT:AMBER;
    }
  }
}

// ── Recommendations ───────────────────────────────────────────────────────────
const recGrid=document.getElementById('rec-grid');
const dlBtn=document.getElementById('download-log-btn');

function buildRecs(d){
  const recs=[];
  const ping=d.ping_avg,loss=d.packet_loss,jitt=d.jitter,dns=d.dns_time,http=d.http_time;
  const scope=d.outage_scope;

  if(scope==='widespread'){
    recs.push({sev:'critical',icon:'&#127758;',heading:'Widespread internet outage detected',
      body:'Multiple diverse servers are unreachable. This is not just your connection - there appears to be a major outage affecting a large portion of the internet.',
      steps:['Check outage.report or downdetector.com to confirm.','Wait for the outage to resolve - there is nothing you can do locally.','Monitor this dashboard for recovery.']});
  } else if(scope==='isp'){
    recs.push({sev:'critical',icon:'&#128225;',heading:'ISP routing issue detected',
      body:'Most external servers are unreachable but a few respond. This points to a routing problem at your ISP rather than a local issue.',
      steps:['Restart your router and modem first.','If that does not help, call your ISP immediately.','Download the log file as evidence before calling.']});
  }

  if(d.quality==='EXCELLENT'||d.quality==='GOOD'){
    recs.push({sev:'good',icon:'&#10003;',heading:'Connection looks healthy',
      body:`Latency ${Math.round(ping||0)} ms, ${(loss||0).toFixed(0)}% packet loss. No action needed.`,
      steps:['Keep this monitor running to catch issues early.','Run a speed test to verify bandwidth matches your plan.']});
  }
  if(ping!=null&&ping>100){
    const sev=ping>200?'critical':'warn';
    recs.push({sev,icon:'&#128034;',heading:'High latency: '+Math.round(ping)+' ms',
      body:'Ideal latency is below 50 ms. High latency causes lag in video calls and gaming.',
      steps:['Move closer to your Wi-Fi router or use an Ethernet cable.',
             'Pause large downloads and streams on other devices.',
             'Restart router: unplug, wait 30 seconds, plug back in.',
             ping>250?'If this persists, call your ISP - high latency often indicates a line fault.':null
      ].filter(Boolean)});
  }
  if(loss!=null&&loss>2){
    const sev=loss>15?'critical':'warn';
    recs.push({sev,icon:'&#128230;',heading:`Packet loss: ${loss.toFixed(1)}%`,
      body:loss>15?'Severe packet loss - your connection is dropping significant data. Disconnections and buffering will occur.':'Some packets are being lost. Calls and streams may stutter.',
      steps:['Restart router and modem (unplug both, wait 30s, plug modem first).',
             'Check Ethernet cable for kinks or damage if using a wired connection.',
             'On Wi-Fi: change your router channel in router settings (e.g. 192.168.1.1).',
             loss>10?'If loss stays above 10% after restarting, call your ISP - likely a faulty line.':null
      ].filter(Boolean)});
  }
  if(jitt!=null&&jitt>50){
    recs.push({sev:'warn',icon:'&#128246;',heading:'Unstable connection - high jitter',
      body:`Jitter is ${Math.round(jitt)} ms. High jitter means inconsistent speeds - video calls will feel choppy.`,
      steps:['Switch from Wi-Fi to a wired Ethernet connection if possible.',
             'Reduce the number of devices actively using the network.',
             'Try the 5 GHz Wi-Fi band instead of 2.4 GHz (faster but shorter range).',
             'Check if router is overheating - ensure it has ventilation.']});
  }
  if(dns!=null&&dns>200){
    recs.push({sev:dns>400?'warn':'info',icon:'&#128269;',heading:'Slow DNS resolution: '+Math.round(dns)+' ms',
      body:'Domain lookups are slow. This makes every new page feel sluggish before it even starts loading.',
      steps:['Switch to a faster DNS server - takes 2 minutes and is free.',
             'Windows: Settings > Network > Change adapter options > IPv4 Properties.',
             'Set Preferred DNS to 1.1.1.1 (Cloudflare) or 8.8.8.8 (Google).']});
  }
  if(http!=null&&http>1500){
    recs.push({sev:'warn',icon:'&#127760;',heading:'Slow web responses: '+Math.round(http)+' ms',
      body:'Websites are slow to respond even when ping looks OK.',
      steps:['Run the Speed Test above to check actual download speed.',
             'Check if a background app (Windows Update, cloud backup) is consuming bandwidth.',
             'Try restarting your router.',
             http>3000?'If speeds are far below your plan, call your ISP.':null
      ].filter(Boolean)});
  }

  const needsISP=(loss>15)||(ping>300)||(d.quality==='CRITICAL'&&loss>10);
  if(needsISP&&!scope){
    recs.push({sev:'critical',icon:'&#128222;',heading:'Consider calling your ISP',
      body:'Your connection quality is seriously degraded. After trying the steps above, if problems persist the issue is likely at your ISP or on the line into your home.',
      steps:['Download the log file (button above) and share it with your ISP as evidence.',
             'Note the time the issue started and whether it affects all devices.',
             'Ask them to run a line test and check for faults in your area.',
             'Request a technician visit if remote tests come back clean.']});
    dlBtn.classList.add('urgent');
  }else{dlBtn.classList.remove('urgent');}

  recGrid.innerHTML='';
  for(const r of recs){
    const steps=(r.steps||[]).map(s=>`<li>${s}</li>`).join('');
    recGrid.innerHTML+=`<div class="rec-card severity-${r.sev}">
      <span class="rec-icon">${r.icon}</span>
      <div class="rec-heading">${r.heading}</div>
      <div class="rec-body">${r.body}${steps?`<ul class="rec-steps">${steps}</ul>`:''}
      </div></div>`;
  }
}

// ── SSE ───────────────────────────────────────────────────────────────────────
function connect(){
  const es=new EventSource('/stream');
  addLog('Connecting to monitor stream...','');
  es.onmessage=(e)=>{
    const d=JSON.parse(e.data);
    setCard('v-ping',fmtMs(d.ping_avg),pingCls(d.ping_avg));
    setCard('v-loss',d.packet_loss!=null?d.packet_loss.toFixed(1):'--',lossCls(d.packet_loss));
    setCard('v-jitter',fmtMs(d.jitter),pingCls(d.jitter));
    setCard('v-dns',fmtMs(d.dns_time),dnsCls(d.dns_time));
    setCard('v-http',fmtMs(d.http_time),httpCls(d.http_time));
    setCard('v-quality',d.quality||'--','');
    if(d.ping_min!=null)
      document.getElementById('v-ping-range').textContent=`min/max: ${Math.round(d.ping_min)}/${Math.round(d.ping_max)} ms`;
    const badge=document.getElementById('status-badge');
    badge.textContent=d.quality;
    badge.className='badge-'+(d.quality||'NO SIGNAL');
    fetch('/history').then(r=>r.json()).then(h=>{
      const lb=h.timestamps.map((_,i)=>i);
      pushData(latencyChart,lb,h.ping_avg,h.ping_min,h.ping_max);
      pushData(lossChart,lb,h.packet_loss);
    });
    if(d.hosts)updateHosts(d.hosts);
    if(d.uptime)updateUptimeUI(d.uptime);
    updateOutageBadge(d.outage_scope);
    buildRecs(d);
    checkThresholds(d);
    if(d.quality!==prevQuality){
      const type=d.quality==='EXCELLENT'||d.quality==='GOOD'?'good':d.quality==='FAIR'?'warn':'bad';
      if(prevQuality!==null)addLog(`Quality: ${prevQuality} -> ${d.quality}`,type);
      prevQuality=d.quality;
    }
    if(d.packet_loss>5)addLog(`Packet loss: ${d.packet_loss.toFixed(1)}%`,d.packet_loss>15?'bad':'warn');
    if(d.ping_avg>200)addLog(`High latency: ${Math.round(d.ping_avg)} ms`,'warn');
  };
  es.onerror=()=>{addLog('Stream disconnected - retrying...','warn');es.close();setTimeout(connect,3000);};
}

// ── Clock ─────────────────────────────────────────────────────────────────────
function tickClock(){document.getElementById('clock').textContent=new Date().toLocaleTimeString('en-GB')}
setInterval(tickClock,1000);tickClock();

// ── Init ──────────────────────────────────────────────────────────────────────
loadISP();
loadSettings();
loadProfiles();
connect();
</script>
</body>
</html>
"""

# ── Routes ────────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return DASHBOARD_HTML

@app.route("/stream")
def stream():
    q = _queue.Queue(maxsize=10)
    with sse_lock:
        sse_clients.append(q)
    def generate():
        try:
            while True:
                try:
                    yield q.get(timeout=30)
                except _queue.Empty:
                    yield ": keepalive\n\n"
        except GeneratorExit:
            with sse_lock:
                if q in sse_clients:
                    sse_clients.remove(q)
    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

@app.route("/history")
def get_history():
    with state_lock:
        return jsonify({
            "timestamps":  list(history["timestamps"]),
            "ping_avg":    list(history["ping_avg"]),
            "ping_min":    list(history["ping_min"]),
            "ping_max":    list(history["ping_max"]),
            "packet_loss": list(history["packet_loss"]),
            "jitter":      list(history["jitter"]),
            "dns_time":    list(history["dns_time"]),
            "http_time":   list(history["http_time"]),
            "per_host":    {k: list(v) for k, v in history["per_host"].items()},
        })

@app.route("/latest")
def get_latest():
    with state_lock:
        return jsonify(dict(latest))

@app.route("/db-summary")
def db_summary():
    period = request.args.get("period", "24h")
    if period == "7d":
        return jsonify(db_daily_summary(7))
    return jsonify(db_hourly_summary(24))

@app.route("/isp-info")
def isp_info():
    return jsonify(get_isp_info())

@app.route("/speedtest", methods=["POST"])
def speedtest():
    box = {}
    t = threading.Thread(target=lambda: box.update({"r": run_speedtest()}), daemon=True)
    t.start(); t.join(timeout=65)
    res = box.get("r", {"download_mbps": None, "upload_mbps": None, "error": "Timed out"})
    return jsonify(res)

@app.route("/traceroute", methods=["POST"])
def traceroute():
    data   = request.get_json(force=True, silent=True) or {}
    target = data.get("target", "8.8.8.8").strip() or "8.8.8.8"
    box    = {}
    t = threading.Thread(target=lambda: box.update({"r": run_traceroute(target)}), daemon=True)
    t.start(); t.join(timeout=90)
    return jsonify(box.get("r", {"error": "Timed out", "hops": [], "target": target}))

@app.route("/profiles", methods=["GET"])
def list_profiles():
    return jsonify(db_list_profiles())

@app.route("/profiles", methods=["POST"])
def create_profile():
    data = request.get_json(force=True, silent=True) or {}
    name = (data.get("name") or "").strip()
    if not name:
        return jsonify({"error": "Name required"}), 400
    # Summarise last 5 min of in-memory history
    with state_lock:
        n  = min(100, len(history["ping_avg"]))
        pa = [x for x in list(history["ping_avg"])[-n:] if x is not None]
        pl = [x for x in list(history["packet_loss"])[-n:] if x is not None]
        pj = [x for x in list(history["jitter"])[-n:] if x is not None]
    summary = {
        "avg_ping":   round(sum(pa)/len(pa), 1) if pa else None,
        "avg_loss":   round(sum(pl)/len(pl), 1) if pl else None,
        "avg_jitter": round(sum(pj)/len(pj), 1) if pj else None,
        "sample_count": n,
    }
    pid = db_save_profile(name, summary)
    return jsonify({"id": pid, "name": name, "summary": summary})

@app.route("/profiles/<int:pid>", methods=["DELETE"])
def delete_profile(pid):
    db_delete_profile(pid)
    return jsonify({"deleted": pid})

@app.route("/api/settings", methods=["GET"])
def get_settings_route():
    return jsonify(db_get_settings())

@app.route("/api/settings", methods=["POST"])
def save_settings_route():
    data = request.get_json(force=True, silent=True) or {}
    db_save_settings(data)
    return jsonify({"ok": True})

@app.route("/outage-check")
def outage_check():
    with outage_lock:
        return jsonify(outage_cache)

@app.route("/download-log")
def download_log():
    with event_log_lock:
        lines = ["NET-PULSE Internet Quality Log",
                 f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
                 "="*70, ""]
        lines.append(f"{'TIMESTAMP':<25} {'LEVEL':<10} {'MESSAGE':<40} DETAILS")
        lines.append("-"*100)
        for e in event_log:
            det = {k: v for k, v in e.items() if k not in ("ts","level","message") and v is not None}
            lines.append(f"{e['ts']:<25} {e['level']:<10} {e['message']:<40} "
                         f"{'  '.join(f'{k}={v}' for k,v in det.items())}")
        content = "\n".join(lines)
    resp = make_response(content)
    fname = f"netpulse_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    resp.headers["Content-Disposition"] = f"attachment; filename={fname}"
    resp.headers["Content-Type"] = "text/plain"
    return resp

# ── Entry point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import webbrowser

    print("\n" + "="*54)
    print("  NET-PULSE  Internet Quality Monitor")
    print("="*54)
    print(f"  Pinging {len(PING_HOSTS)} hosts  |  interval: {POLL_INTERVAL}s")
    print(f"  Database: {DB_PATH}")
    print(f"  Dashboard: http://localhost:5555")
    print("  Press Ctrl+C to stop\n")

    init_db()

    t = threading.Thread(target=poll_loop, daemon=True)
    t.start()
    time.sleep(0.5)
    webbrowser.open("http://localhost:5555")
    app.run(host="127.0.0.1", port=5555, threaded=True, use_reloader=False)
