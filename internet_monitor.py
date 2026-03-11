#!/usr/bin/env python3
"""
Internet Quality Monitor
Real-time network diagnostics dashboard — runs at http://localhost:5555
"""

import subprocess
import platform
import time
import threading
import json
import socket
import urllib.request
import urllib.error
from collections import deque
from datetime import datetime, timezone
from flask import Flask, Response, jsonify

# ─── Config ──────────────────────────────────────────────────────────────────
PING_HOSTS = [
    {"name": "Cloudflare",  "host": "1.1.1.1"},
    {"name": "Google DNS",  "host": "8.8.8.8"},
    {"name": "OpenDNS",     "host": "208.67.222.222"},
]
DNS_HOSTS = ["google.com", "github.com", "cloudflare.com"]
HTTP_TARGETS = [
    {"name": "Google",     "url": "https://www.google.com"},
    {"name": "Cloudflare", "url": "https://www.cloudflare.com"},
]
POLL_INTERVAL   = 3    # seconds between checks
HISTORY_POINTS  = 120  # data points to keep (~6 min at 3s)

# ─── State ───────────────────────────────────────────────────────────────────
history = {
    "timestamps":    deque(maxlen=HISTORY_POINTS),
    "ping_avg":      deque(maxlen=HISTORY_POINTS),
    "ping_min":      deque(maxlen=HISTORY_POINTS),
    "ping_max":      deque(maxlen=HISTORY_POINTS),
    "packet_loss":   deque(maxlen=HISTORY_POINTS),
    "jitter":        deque(maxlen=HISTORY_POINTS),
    "dns_time":      deque(maxlen=HISTORY_POINTS),
    "http_time":     deque(maxlen=HISTORY_POINTS),
    "per_host":      {h["name"]: deque(maxlen=HISTORY_POINTS) for h in PING_HOSTS},
}
latest = {}
state_lock = threading.Lock()
sse_clients = []
sse_lock = threading.Lock()
event_log = []          # persistent log for download
event_log_lock = threading.Lock()
MAX_LOG_ENTRIES = 5000

# ─── Measurement helpers ──────────────────────────────────────────────────────
def ping_host(host, count=4, timeout=2):
    """Returns (avg_ms, min_ms, max_ms, loss_pct) or None on total failure."""
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", str(count), "-w", str(timeout * 1000), host]
    else:
        cmd = ["ping", "-c", str(count), "-W", str(timeout), host]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout * count + 5)
        out = result.stdout + result.stderr
    except Exception:
        return None

    import re
    loss = 100.0
    # Windows: "(0% loss)"  |  Linux/Mac: "0% packet loss"
    loss_m = re.search(r"(\d+(?:\.\d+)?)\s*%\s*(?:packet\s+)?loss", out, re.I)
    if loss_m:
        loss = float(loss_m.group(1))

    if system == "windows":
        stat_m = re.search(r"Minimum\s*=\s*(\d+)ms.*Maximum\s*=\s*(\d+)ms.*Average\s*=\s*(\d+)ms", out, re.I)
        if stat_m:
            mn, mx, avg = float(stat_m.group(1)), float(stat_m.group(2)), float(stat_m.group(3))
            return avg, mn, mx, loss
    else:
        stat_m = re.search(r"min/avg/max(?:/\w+)?\s*=\s*([\d.]+)/([\d.]+)/([\d.]+)", out)
        if stat_m:
            mn, avg, mx = float(stat_m.group(1)), float(stat_m.group(2)), float(stat_m.group(3))
            return avg, mn, mx, loss

    if loss == 100.0:
        return None
    return None

def measure_dns(hosts=DNS_HOSTS):
    """Returns avg DNS resolution time in ms."""
    times = []
    for h in hosts:
        try:
            t0 = time.perf_counter()
            socket.getaddrinfo(h, 80)
            times.append((time.perf_counter() - t0) * 1000)
        except Exception:
            pass
    return round(sum(times) / len(times), 2) if times else None

def measure_http(targets=HTTP_TARGETS):
    """Returns avg HTTP response time in ms."""
    times = []
    for t in targets:
        try:
            t0 = time.perf_counter()
            req = urllib.request.Request(t["url"], method="HEAD",
                headers={"User-Agent": "NetMonitor/1.0"})
            urllib.request.urlopen(req, timeout=5)
            times.append((time.perf_counter() - t0) * 1000)
        except Exception:
            pass
    return round(sum(times) / len(times), 2) if times else None

def quality_label(avg_ms, loss_pct):
    if avg_ms is None:       return "NO SIGNAL"
    if loss_pct >= 20:       return "CRITICAL"
    if avg_ms > 200 or loss_pct >= 10: return "POOR"
    if avg_ms > 100 or loss_pct >= 5:  return "FAIR"
    if avg_ms > 50:          return "GOOD"
    return "EXCELLENT"

def get_isp_info():
    """Fetch public IP, ISP name, and location from ipapi.co."""
    try:
        req = urllib.request.Request(
            "https://ipapi.co/json/",
            headers={"User-Agent": "NetMonitor/1.0"}
        )
        with urllib.request.urlopen(req, timeout=8) as r:
            data = json.loads(r.read().decode())
        return {
            "ip":       data.get("ip", "Unknown"),
            "isp":      data.get("org", "Unknown ISP"),
            "city":     data.get("city", ""),
            "region":   data.get("region", ""),
            "country":  data.get("country_name", ""),
            "timezone": data.get("timezone", ""),
        }
    except Exception as e:
        return {"ip": "Unavailable", "isp": "Could not fetch ISP info", "city": "", "region": "", "country": "", "timezone": ""}

def run_speedtest():
    """
    Measure download and upload speed using Cloudflare's speed endpoint.
    Returns {"download_mbps": float, "upload_mbps": float, "error": str|None}
    """
    result = {"download_mbps": None, "upload_mbps": None, "error": None}
    try:
        # ── Download: fetch 10 MB from Cloudflare speed test ──
        dl_url = "https://speed.cloudflare.com/__down?bytes=10000000"
        req = urllib.request.Request(dl_url, headers={"User-Agent": "NetMonitor/1.0"})
        t0 = time.perf_counter()
        with urllib.request.urlopen(req, timeout=30) as r:
            data = r.read()
        elapsed = time.perf_counter() - t0
        mb = len(data) / 1_000_000
        result["download_mbps"] = round((mb * 8) / elapsed, 2)
    except Exception as e:
        result["error"] = f"Download failed: {e}"

    try:
        # ── Upload: POST 5 MB of zeros to Cloudflare ──
        upload_data = b"\x00" * 5_000_000
        req = urllib.request.Request(
            "https://speed.cloudflare.com/__up",
            data=upload_data,
            headers={"Content-Type": "application/octet-stream",
                     "User-Agent": "NetMonitor/1.0"}
        )
        t0 = time.perf_counter()
        with urllib.request.urlopen(req, timeout=30) as r:
            r.read()
        elapsed = time.perf_counter() - t0
        mb = len(upload_data) / 1_000_000
        result["upload_mbps"] = round((mb * 8) / elapsed, 2)
    except Exception as e:
        result["error"] = (result.get("error") or "") + f" Upload failed: {e}"

    return result

def log_event(level, message, data=None):
    """Append an entry to the persistent event log."""
    entry = {
        "ts":      datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "level":   level,   # INFO / WARN / CRITICAL
        "message": message,
    }
    if data:
        entry.update(data)
    with event_log_lock:
        event_log.append(entry)
        if len(event_log) > MAX_LOG_ENTRIES:
            event_log.pop(0)

# ─── Polling loop ─────────────────────────────────────────────────────────────
def poll_loop():
    while True:
        ts = datetime.now(timezone.utc).isoformat()

        # Ping each host
        host_results = {}
        all_avgs, all_losses, all_mins, all_maxs = [], [], [], []
        for h in PING_HOSTS:
            r = ping_host(h["host"])
            if r:
                avg, mn, mx, loss = r
                host_results[h["name"]] = {"avg": avg, "min": mn, "max": mx, "loss": loss}
                all_avgs.append(avg)
                all_losses.append(loss)
                all_mins.append(mn)
                all_maxs.append(mx)
            else:
                host_results[h["name"]] = None

        ping_avg    = round(sum(all_avgs)   / len(all_avgs),   1) if all_avgs   else None
        ping_min    = round(min(all_mins),                      1) if all_mins   else None
        ping_max    = round(max(all_maxs),                      1) if all_maxs   else None
        loss_avg    = round(sum(all_losses) / len(all_losses),  1) if all_losses else 100.0
        jitter      = round(ping_max - ping_min, 1) if ping_min is not None else None

        dns_time    = measure_dns()
        http_time   = measure_http()
        quality     = quality_label(ping_avg, loss_avg)

        snapshot = {
            "ts":         ts,
            "ping_avg":   ping_avg,
            "ping_min":   ping_min,
            "ping_max":   ping_max,
            "packet_loss": loss_avg,
            "jitter":     jitter,
            "dns_time":   dns_time,
            "http_time":  http_time,
            "quality":    quality,
            "hosts":      host_results,
        }

        with state_lock:
            history["timestamps"].append(ts)
            history["ping_avg"].append(ping_avg)
            history["ping_min"].append(ping_min)
            history["ping_max"].append(ping_max)
            history["packet_loss"].append(loss_avg)
            history["jitter"].append(jitter)
            history["dns_time"].append(dns_time)
            history["http_time"].append(http_time)
            for name, val in host_results.items():
                history["per_host"][name].append(val["avg"] if val else None)
            prev_quality = latest.get("quality")
            latest.update(snapshot)

        # Persistent event log
        log_event("INFO", "Poll", {
            "ping_avg": ping_avg, "packet_loss": loss_avg,
            "jitter": jitter, "dns_time": dns_time,
            "http_time": http_time, "quality": quality,
        })
        if loss_avg and loss_avg > 5:
            log_event("WARN" if loss_avg < 20 else "CRITICAL",
                      f"Packet loss {loss_avg:.1f}%", {"packet_loss": loss_avg})
        if ping_avg and ping_avg > 200:
            log_event("WARN", f"High latency {ping_avg:.0f} ms", {"ping_avg": ping_avg})
        if dns_time and dns_time > 400:
            log_event("WARN", f"Slow DNS {dns_time:.0f} ms", {"dns_time": dns_time})
        if quality != prev_quality and prev_quality is not None:
            lvl = "CRITICAL" if quality in ("CRITICAL","POOR") else \
                  "WARN"     if quality == "FAIR" else "INFO"
            log_event(lvl, f"Quality changed {prev_quality} → {quality}")

        # Push to SSE clients
        payload = "data: " + json.dumps(snapshot) + "\n\n"
        with sse_lock:
            dead = []
            for q in sse_clients:
                try:
                    q.put_nowait(payload)
                except Exception:
                    dead.append(q)
            for d in dead:
                sse_clients.remove(d)

        time.sleep(POLL_INTERVAL)

# ─── Flask app ────────────────────────────────────────────────────────────────
app = Flask(__name__)

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>NET PULSE — Internet Monitor</title>
<link href="https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Barlow:wght@300;400;600;700;900&display=swap" rel="stylesheet">
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<style>
  :root {
    --bg:        #080c10;
    --panel:     #0d1520;
    --border:    #1a2a40;
    --accent:    #00e5ff;
    --green:     #00ff88;
    --amber:     #ffb300;
    --red:       #ff3d3d;
    --dim:       #3a5070;
    --text:      #c8dff0;
    --mono:      'Share Tech Mono', monospace;
    --sans:      'Barlow', sans-serif;
  }

  * { margin: 0; padding: 0; box-sizing: border-box; }

  body {
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    min-height: 100vh;
    overflow-x: hidden;
  }

  /* Scanline overlay */
  body::after {
    content: '';
    position: fixed; inset: 0;
    background: repeating-linear-gradient(
      0deg, transparent, transparent 2px,
      rgba(0,0,0,0.03) 2px, rgba(0,0,0,0.03) 4px
    );
    pointer-events: none;
    z-index: 9999;
  }

  /* ── Tooltip system ── */
  [data-tooltip] { position: relative; cursor: help; }
  [data-tooltip]::after {
    content: attr(data-tooltip);
    position: absolute;
    bottom: calc(100% + 10px);
    left: 50%;
    transform: translateX(-50%);
    background: #0a1828;
    border: 1px solid var(--accent);
    color: var(--text);
    font-family: var(--sans);
    font-size: 0.72rem;
    font-weight: 400;
    line-height: 1.5;
    padding: 8px 12px;
    border-radius: 4px;
    width: max-content;
    max-width: 240px;
    white-space: normal;
    z-index: 1000;
    opacity: 0;
    pointer-events: none;
    transition: opacity 0.2s;
    box-shadow: 0 4px 20px rgba(0,0,0,0.5);
    text-align: left;
  }
  [data-tooltip]::before {
    content: '';
    position: absolute;
    bottom: calc(100% + 4px);
    left: 50%;
    transform: translateX(-50%);
    border: 6px solid transparent;
    border-top-color: var(--accent);
    z-index: 1001;
    opacity: 0;
    pointer-events: none;
    transition: opacity 0.2s;
  }
  [data-tooltip]:hover::after,
  [data-tooltip]:hover::before { opacity: 1; }

  /* ── Header ── */
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 18px 32px;
    border-bottom: 1px solid var(--border);
    background: linear-gradient(90deg, #0a1520 0%, #060c14 100%);
  }

  .logo {
    font-family: var(--mono);
    font-size: 1.3rem;
    letter-spacing: 4px;
    color: var(--accent);
    text-shadow: 0 0 20px rgba(0,229,255,0.4);
  }

  .logo span { color: var(--dim); }

  .header-right {
    display: flex;
    align-items: center;
    gap: 24px;
  }

  #clock {
    font-family: var(--mono);
    font-size: 0.85rem;
    color: var(--dim);
    letter-spacing: 2px;
  }

  #status-badge {
    font-family: var(--mono);
    font-size: 0.7rem;
    letter-spacing: 3px;
    padding: 6px 14px;
    border-radius: 3px;
    font-weight: 700;
    border: 1px solid;
    transition: all 0.4s;
  }

  .badge-EXCELLENT { color: var(--green);  border-color: var(--green);  background: rgba(0,255,136,0.08); text-shadow: 0 0 12px var(--green); }
  .badge-GOOD      { color: var(--accent); border-color: var(--accent); background: rgba(0,229,255,0.08); text-shadow: 0 0 12px var(--accent); }
  .badge-FAIR      { color: var(--amber);  border-color: var(--amber);  background: rgba(255,179,0,0.08);  text-shadow: 0 0 12px var(--amber); }
  .badge-POOR      { color: var(--red);    border-color: var(--red);    background: rgba(255,61,61,0.08);  text-shadow: 0 0 12px var(--red); }
  .badge-CRITICAL  { color: var(--red);    border-color: var(--red);    background: rgba(255,61,61,0.15);  animation: blink 0.8s step-end infinite; }
  .badge-NO\ SIGNAL { color: #888; border-color: #444; background: rgba(0,0,0,0.3); }

  @keyframes blink { 50% { opacity: 0.2; } }

  /* ── ISP Info Bar ── */
  #isp-bar {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 0;
    padding: 10px 32px;
    background: rgba(0,229,255,0.03);
    border-bottom: 1px solid var(--border);
    font-family: var(--mono);
    font-size: 0.7rem;
    color: var(--dim);
    letter-spacing: 1px;
  }

  .isp-item {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 0 20px 0 0;
    margin: 0 20px 0 0;
    border-right: 1px solid var(--border);
  }
  .isp-item:last-child { border-right: none; margin-right: 0; padding-right: 0; }
  .isp-label { color: #2a4060; text-transform: uppercase; letter-spacing: 2px; font-size: 0.6rem; }
  .isp-value { color: var(--text); }
  #isp-ip { color: var(--accent); }

  /* ── Layout ── */
  main { padding: 24px 32px; display: grid; gap: 20px; }

  /* ── Metric Cards ── */
  .cards {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
    gap: 14px;
  }

  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 20px;
    position: relative;
    overflow: hidden;
    transition: border-color 0.3s;
  }

  .card::before {
    content: '';
    position: absolute;
    top: 0; left: 0; right: 0;
    height: 2px;
    background: var(--accent);
    opacity: 0.6;
  }

  .card-label {
    font-family: var(--mono);
    font-size: 0.62rem;
    letter-spacing: 3px;
    color: var(--dim);
    margin-bottom: 12px;
    text-transform: uppercase;
    display: inline-block;
  }

  .card-value {
    font-family: var(--mono);
    font-size: 2.2rem;
    font-weight: 400;
    line-height: 1;
    color: var(--accent);
    text-shadow: 0 0 20px rgba(0,229,255,0.3);
    transition: color 0.4s, text-shadow 0.4s;
  }

  .card-unit {
    font-family: var(--mono);
    font-size: 0.7rem;
    color: var(--dim);
    margin-top: 6px;
    letter-spacing: 2px;
  }

  .card-sub {
    font-family: var(--mono);
    font-size: 0.65rem;
    color: var(--dim);
    margin-top: 10px;
  }

  .val-good     { color: var(--green)  !important; text-shadow: 0 0 20px rgba(0,255,136,0.3) !important; }
  .val-ok       { color: var(--accent) !important; text-shadow: 0 0 20px rgba(0,229,255,0.3) !important; }
  .val-warn     { color: var(--amber)  !important; text-shadow: 0 0 20px rgba(255,179,0,0.3) !important; }
  .val-bad      { color: var(--red)    !important; text-shadow: 0 0 20px rgba(255,61,61,0.3) !important; }

  /* ── Charts ── */
  .charts {
    display: grid;
    grid-template-columns: 2fr 1fr;
    gap: 20px;
  }

  .chart-panel {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 20px;
  }

  .chart-title {
    font-family: var(--mono);
    font-size: 0.65rem;
    letter-spacing: 3px;
    color: var(--dim);
    margin-bottom: 16px;
    text-transform: uppercase;
    display: inline-block;
  }

  .chart-wrap { position: relative; height: 180px; }

  /* ── Speed Test ── */
  #speed-panel {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 24px;
  }

  .speed-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 20px;
    flex-wrap: wrap;
    gap: 12px;
  }

  .speed-title {
    font-family: var(--mono);
    font-size: 0.65rem;
    letter-spacing: 3px;
    color: var(--dim);
    text-transform: uppercase;
    display: inline-block;
  }

  #run-speedtest-btn {
    font-family: var(--mono);
    font-size: 0.68rem;
    letter-spacing: 2px;
    padding: 9px 20px;
    border: 1px solid var(--accent);
    border-radius: 3px;
    background: rgba(0,229,255,0.07);
    color: var(--accent);
    cursor: pointer;
    transition: all 0.2s;
    position: relative;
    overflow: hidden;
  }

  #run-speedtest-btn:hover:not(:disabled) {
    background: rgba(0,229,255,0.15);
    box-shadow: 0 0 16px rgba(0,229,255,0.2);
  }

  #run-speedtest-btn:disabled {
    opacity: 0.5;
    cursor: not-allowed;
    border-color: var(--dim);
    color: var(--dim);
  }

  .speed-results {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 16px;
  }

  .speed-box {
    background: rgba(0,0,0,0.2);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 20px;
    text-align: center;
    transition: border-color 0.4s;
  }

  .speed-box.active { border-color: var(--accent); }

  .speed-box-icon { font-size: 1.4rem; margin-bottom: 8px; }
  .speed-box-label {
    font-family: var(--mono);
    font-size: 0.6rem;
    letter-spacing: 3px;
    color: var(--dim);
    margin-bottom: 10px;
    text-transform: uppercase;
  }

  .speed-box-value {
    font-family: var(--mono);
    font-size: 2.4rem;
    color: var(--accent);
    line-height: 1;
    text-shadow: 0 0 20px rgba(0,229,255,0.3);
    transition: color 0.4s;
  }

  .speed-box-unit {
    font-family: var(--mono);
    font-size: 0.65rem;
    color: var(--dim);
    margin-top: 6px;
    letter-spacing: 2px;
  }

  .speed-box-context {
    font-size: 0.7rem;
    color: var(--dim);
    margin-top: 8px;
    min-height: 18px;
  }

  #speed-status {
    font-family: var(--mono);
    font-size: 0.68rem;
    color: var(--dim);
    margin-top: 14px;
    text-align: center;
    letter-spacing: 1px;
    min-height: 18px;
  }

  .progress-bar-wrap {
    width: 100%;
    height: 3px;
    background: var(--border);
    border-radius: 2px;
    margin-top: 12px;
    overflow: hidden;
  }

  .progress-bar {
    height: 100%;
    width: 0%;
    background: var(--accent);
    border-radius: 2px;
    transition: width 0.3s ease;
    box-shadow: 0 0 8px var(--accent);
  }

  /* ── Bottom grid ── */
  .bottom-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 20px;
  }

  .panel {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 20px;
  }

  .panel-title {
    font-family: var(--mono);
    font-size: 0.65rem;
    letter-spacing: 3px;
    color: var(--dim);
    margin-bottom: 16px;
    text-transform: uppercase;
    display: inline-block;
  }

  .host-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 10px 0;
    border-bottom: 1px solid var(--border);
    gap: 12px;
  }

  .host-row:last-child { border-bottom: none; }

  .host-name {
    font-family: var(--mono);
    font-size: 0.8rem;
    color: var(--text);
    min-width: 100px;
  }

  .host-bar-wrap {
    flex: 1;
    background: rgba(255,255,255,0.04);
    border-radius: 2px;
    height: 4px;
    overflow: hidden;
  }

  .host-bar {
    height: 100%;
    border-radius: 2px;
    background: var(--accent);
    transition: width 0.6s ease;
  }

  .host-ping {
    font-family: var(--mono);
    font-size: 0.78rem;
    color: var(--accent);
    min-width: 64px;
    text-align: right;
  }

  .host-loss {
    font-family: var(--mono);
    font-size: 0.7rem;
    min-width: 48px;
    text-align: right;
  }

  /* ── Log ── */
  #log-list {
    list-style: none;
    max-height: 160px;
    overflow-y: auto;
    scrollbar-width: thin;
    scrollbar-color: var(--border) transparent;
  }

  #log-list li {
    font-family: var(--mono);
    font-size: 0.7rem;
    padding: 5px 0;
    border-bottom: 1px solid rgba(26,42,64,0.4);
    display: flex;
    gap: 12px;
    color: var(--dim);
  }

  #log-list li .log-ts   { color: #2a4a6a; flex-shrink: 0; }
  #log-list li .log-msg  { color: var(--text); }
  #log-list li.log-warn  .log-msg { color: var(--amber); }
  #log-list li.log-bad   .log-msg { color: var(--red); }
  #log-list li.log-good  .log-msg { color: var(--green); }

  /* ── Recommendations ── */
  #recommendations {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 24px;
  }

  .rec-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 18px;
    flex-wrap: wrap;
    gap: 12px;
  }

  .rec-title {
    font-family: var(--mono);
    font-size: 0.65rem;
    letter-spacing: 3px;
    color: var(--dim);
    text-transform: uppercase;
    display: inline-block;
  }

  #download-log-btn {
    font-family: var(--mono);
    font-size: 0.65rem;
    letter-spacing: 2px;
    padding: 7px 16px;
    border: 1px solid var(--dim);
    border-radius: 3px;
    background: transparent;
    color: var(--dim);
    cursor: pointer;
    transition: all 0.2s;
    text-decoration: none;
    display: inline-block;
  }

  #download-log-btn:hover {
    border-color: var(--accent);
    color: var(--accent);
    background: rgba(0,229,255,0.06);
  }

  #download-log-btn.urgent {
    border-color: var(--amber);
    color: var(--amber);
    background: rgba(255,179,0,0.06);
    animation: subtlepulse 2s ease-in-out infinite;
  }

  @keyframes subtlepulse {
    0%,100% { box-shadow: 0 0 0 0 rgba(255,179,0,0); }
    50%      { box-shadow: 0 0 0 4px rgba(255,179,0,0.15); }
  }

  .rec-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
    gap: 12px;
  }

  .rec-card {
    border-radius: 4px;
    padding: 16px;
    border: 1px solid;
    position: relative;
    transition: opacity 0.4s, transform 0.4s;
  }

  .rec-card.severity-info     { border-color: rgba(0,229,255,0.2);  background: rgba(0,229,255,0.04); }
  .rec-card.severity-warn     { border-color: rgba(255,179,0,0.3);  background: rgba(255,179,0,0.05); }
  .rec-card.severity-critical { border-color: rgba(255,61,61,0.35); background: rgba(255,61,61,0.06); }
  .rec-card.severity-good     { border-color: rgba(0,255,136,0.2);  background: rgba(0,255,136,0.04); }

  .rec-icon { font-size: 1.3rem; margin-bottom: 8px; display: block; }

  .rec-heading {
    font-family: var(--sans);
    font-weight: 700;
    font-size: 0.85rem;
    margin-bottom: 6px;
    letter-spacing: 0.5px;
  }

  .rec-card.severity-info     .rec-heading { color: var(--accent); }
  .rec-card.severity-warn     .rec-heading { color: var(--amber); }
  .rec-card.severity-critical .rec-heading { color: var(--red); }
  .rec-card.severity-good     .rec-heading { color: var(--green); }

  .rec-body {
    font-size: 0.78rem;
    line-height: 1.6;
    color: var(--text);
    opacity: 0.85;
  }

  .rec-steps { list-style: none; margin-top: 8px; }

  .rec-steps li {
    font-size: 0.75rem;
    color: var(--text);
    opacity: 0.8;
    padding: 3px 0 3px 16px;
    position: relative;
    line-height: 1.5;
  }

  .rec-steps li::before { content: '›'; position: absolute; left: 0; color: var(--dim); }

  /* ── Footer ── */
  footer {
    border-top: 1px solid var(--border);
    margin-top: 8px;
    padding: 20px 32px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 12px;
  }

  .footer-left {
    font-family: var(--mono);
    font-size: 0.6rem;
    letter-spacing: 2px;
    color: var(--border);
  }

  .footer-powered {
    display: flex;
    align-items: center;
    gap: 16px;
  }

  .powered-label {
    font-family: var(--mono);
    font-size: 0.58rem;
    letter-spacing: 2px;
    color: #1a2a40;
    text-transform: uppercase;
  }

  .powered-badges {
    display: flex;
    gap: 10px;
    align-items: center;
  }

  .powered-badge {
    font-family: var(--mono);
    font-size: 0.6rem;
    letter-spacing: 1px;
    padding: 4px 10px;
    border: 1px solid #1a2a40;
    border-radius: 2px;
    color: #1e3050;
    transition: all 0.2s;
  }

  .powered-badge:hover {
    border-color: var(--dim);
    color: var(--dim);
  }

  /* ── Pulse animation on live dot ── */
  .live-dot {
    display: inline-block;
    width: 6px; height: 6px;
    border-radius: 50%;
    background: var(--green);
    box-shadow: 0 0 8px var(--green);
    animation: pulse 2s ease-in-out infinite;
    vertical-align: middle;
    margin-right: 8px;
  }

  @keyframes pulse {
    0%,100% { opacity: 1; transform: scale(1); }
    50%      { opacity: 0.4; transform: scale(0.6); }
  }
</style>
</head>
<body>

<header>
  <div class="logo">NET<span>▸</span>PULSE</div>
  <div class="header-right">
    <div id="clock">--:--:--</div>
    <div id="status-badge" class="badge-NO\ SIGNAL"
         data-tooltip="Overall connection quality based on latency and packet loss. Updates every 3 seconds.">CONNECTING…</div>
  </div>
</header>

<!-- ── ISP Info Bar ── -->
<div id="isp-bar">
  <div class="isp-item" data-tooltip="Your public IP address — the address websites see when you connect. Not your local/home network IP.">
    <span class="isp-label">IP</span>
    <span class="isp-value" id="isp-ip">Fetching…</span>
  </div>
  <div class="isp-item" data-tooltip="Your Internet Service Provider — the company supplying your internet connection.">
    <span class="isp-label">ISP</span>
    <span class="isp-value" id="isp-name">—</span>
  </div>
  <div class="isp-item" data-tooltip="Your approximate location based on your IP address. This is public information visible to any website you visit.">
    <span class="isp-label">Location</span>
    <span class="isp-value" id="isp-location">—</span>
  </div>
  <div class="isp-item" data-tooltip="Timezone detected from your IP address.">
    <span class="isp-label">Timezone</span>
    <span class="isp-value" id="isp-tz">—</span>
  </div>
</div>

<main>

  <!-- ── Metric cards ── -->
  <div class="cards">
    <div class="card" data-tooltip="Average round-trip ping time to 3 servers. Below 50 ms is excellent. Above 150 ms will feel noticeable in video calls and gaming.">
      <div class="card-label">Latency (avg)</div>
      <div class="card-value" id="v-ping">—</div>
      <div class="card-unit">MS</div>
      <div class="card-sub" id="v-ping-range">min/max: —/—</div>
    </div>
    <div class="card" data-tooltip="Percentage of data packets that never arrived. 0% is perfect. Above 5% causes stuttering in calls. Above 15% means your connection is seriously degraded.">
      <div class="card-label">Packet Loss</div>
      <div class="card-value" id="v-loss">—</div>
      <div class="card-unit">%</div>
    </div>
    <div class="card" data-tooltip="How much your ping varies between measurements. Low jitter = stable connection. High jitter = inconsistent connection, making video calls choppy even if average ping looks okay.">
      <div class="card-label">Jitter</div>
      <div class="card-value" id="v-jitter">—</div>
      <div class="card-unit">MS</div>
    </div>
    <div class="card" data-tooltip="How long it takes to look up a website's address (like looking up a number in a phone book). Slow DNS makes every new page feel sluggish before it even starts loading.">
      <div class="card-label">DNS Resolve</div>
      <div class="card-value" id="v-dns">—</div>
      <div class="card-unit">MS</div>
    </div>
    <div class="card" data-tooltip="How long it takes to get the first response from a real website (Google & Cloudflare). High values mean web pages will feel slow to load.">
      <div class="card-label">HTTP Resp.</div>
      <div class="card-value" id="v-http">—</div>
      <div class="card-unit">MS</div>
    </div>
    <div class="card" style="border-color: rgba(0,229,255,0.2);"
         data-tooltip="Overall signal quality grade: EXCELLENT · GOOD · FAIR · POOR · CRITICAL — calculated from latency and packet loss combined.">
      <div class="card-label">Signal</div>
      <div class="card-value" id="v-quality" style="font-size:1.1rem; margin-top:8px;">—</div>
      <div class="card-unit" style="margin-top:10px;"><span class="live-dot"></span>LIVE</div>
    </div>
  </div>

  <!-- ── Charts ── -->
  <div class="charts">
    <div class="chart-panel">
      <div class="chart-title" data-tooltip="Shows how your ping (response time) has changed over the last ~6 minutes. Flat lines mean stable connection. Spikes mean something caused temporary slowdowns.">▸ Latency History (ms)</div>
      <div class="chart-wrap"><canvas id="latency-chart"></canvas></div>
    </div>
    <div class="chart-panel">
      <div class="chart-title" data-tooltip="Shows what percentage of data packets were lost over time. Should stay at 0%. Any value above 0% means some data is not reaching its destination.">▸ Packet Loss (%)</div>
      <div class="chart-wrap"><canvas id="loss-chart"></canvas></div>
    </div>
  </div>

  <!-- ── Speed Test ── -->
  <div id="speed-panel">
    <div class="speed-header">
      <div class="speed-title" data-tooltip="Measures your actual download and upload speeds using Cloudflare's speed test servers. Click the button to start — it takes about 20–30 seconds to complete.">▸ Speed Test</div>
      <button id="run-speedtest-btn" onclick="startSpeedTest()"
              data-tooltip="Click to run a full download + upload speed test. The test downloads 10 MB and uploads 5 MB to measure your real-world speeds.">
        ▶ RUN SPEED TEST
      </button>
    </div>
    <div class="speed-results">
      <div class="speed-box" id="dl-box">
        <div class="speed-box-icon">⬇</div>
        <div class="speed-box-label" data-tooltip="Download speed: how fast data comes from the internet to your device. Streaming, browsing, and updates all use download bandwidth.">Download Speed</div>
        <div class="speed-box-value" id="dl-val">—</div>
        <div class="speed-box-unit">Mbps</div>
        <div class="speed-box-context" id="dl-ctx"></div>
      </div>
      <div class="speed-box" id="ul-box">
        <div class="speed-box-icon">⬆</div>
        <div class="speed-box-label" data-tooltip="Upload speed: how fast data goes from your device to the internet. Video calls, file sharing, and cloud backups all use upload bandwidth.">Upload Speed</div>
        <div class="speed-box-value" id="ul-val">—</div>
        <div class="speed-box-unit">Mbps</div>
        <div class="speed-box-context" id="ul-ctx"></div>
      </div>
    </div>
    <div class="progress-bar-wrap"><div class="progress-bar" id="speed-progress"></div></div>
    <div id="speed-status">Press "Run Speed Test" to measure your download and upload speeds.</div>
  </div>

  <!-- ── Bottom grid ── -->
  <div class="bottom-grid">
    <div class="panel">
      <div class="panel-title" data-tooltip="Shows individual ping results to each of the 3 test servers. If one server is red but others are green, that server may have its own issue — not your internet. If all are red, your connection is the problem.">▸ Per-Host Status</div>
      <div id="host-rows"></div>
    </div>
    <div class="panel">
      <div class="panel-title" data-tooltip="A live log of connection quality changes and anomalies detected during this session. Quality changes, packet loss spikes, and high latency events are all recorded here.">▸ Event Log</div>
      <ul id="log-list"></ul>
    </div>
  </div>

  <!-- ── Recommendations ── -->
  <div id="recommendations">
    <div class="rec-header">
      <div class="rec-title" data-tooltip="Automatically generated advice based on your current connection metrics. Updates in real time as your connection quality changes.">▸ Recommendations &amp; Solutions</div>
      <a href="/download-log" id="download-log-btn" download
         data-tooltip="Download a full timestamped log of all readings and events during this session. Useful to share with your ISP when reporting problems.">⬇ Download Log</a>
    </div>
    <div class="rec-grid" id="rec-grid">
      <div class="rec-card severity-info">
        <span class="rec-icon">⏳</span>
        <div class="rec-heading">Waiting for data…</div>
        <div class="rec-body">Recommendations will appear here once the monitor has collected a few readings.</div>
      </div>
    </div>
  </div>

</main>

<footer>
  <div class="footer-left">NET▸PULSE · REFRESHES EVERY 3s · LOCAL ONLY · NO DATA LEAVES THIS MACHINE</div>
  <div class="footer-powered">
    <span class="powered-label">Powered by</span>
    <div class="powered-badges">
      <span class="powered-badge" data-tooltip="The Python web framework serving this dashboard locally on your machine.">Python · Flask</span>
      <span class="powered-badge" data-tooltip="Chart.js renders the real-time latency and packet loss graphs.">Chart.js</span>
      <span class="powered-badge" data-tooltip="ipapi.co provides ISP name, location, and public IP information.">ipapi.co</span>
      <span class="powered-badge" data-tooltip="Cloudflare's speed test infrastructure is used for download and upload speed measurements.">Cloudflare Speed</span>
    </div>
  </div>
</footer>

<script>
// ── Chart setup ──────────────────────────────────────────────────────────────
const ACCENT = '#00e5ff', GREEN = '#00ff88', AMBER = '#ffb300', RED = '#ff3d3d', DIM = '#1a2a40';

const chartDefaults = {
  responsive: true, maintainAspectRatio: false,
  animation: { duration: 400 },
  interaction: { intersect: false, mode: 'index' },
  plugins: { legend: { display: false }, tooltip: {
    backgroundColor: '#0d1520', borderColor: '#1a2a40', borderWidth: 1,
    titleColor: '#3a5070', bodyColor: '#c8dff0',
    titleFont: { family: 'Share Tech Mono', size: 10 },
    bodyFont:  { family: 'Share Tech Mono', size: 11 },
  }},
  scales: {
    x: { display: false },
    y: {
      grid:   { color: DIM, lineWidth: 0.5 },
      ticks:  { color: '#2a4a6a', font: { family: 'Share Tech Mono', size: 9 }, maxTicksLimit: 5 },
      border: { color: DIM },
    }
  }
};

function makeDataset(color, fill=true) {
  return {
    data: [], borderColor: color, borderWidth: 1.5,
    pointRadius: 0, tension: 0.3,
    fill: fill ? 'origin' : false,
    backgroundColor: fill ? color.replace(')', ',0.08)').replace('rgb','rgba') : 'transparent',
  };
}

const latencyCtx = document.getElementById('latency-chart').getContext('2d');
const latencyChart = new Chart(latencyCtx, {
  type: 'line',
  data: {
    labels: [],
    datasets: [
      { ...makeDataset(ACCENT), label: 'Avg' },
      { ...makeDataset(GREEN,  false), label: 'Min', borderWidth: 1, borderDash:[3,3] },
      { ...makeDataset(RED,    false), label: 'Max', borderWidth: 1, borderDash:[3,3] },
    ]
  },
  options: { ...chartDefaults, scales: { ...chartDefaults.scales,
    y: { ...chartDefaults.scales.y, min: 0, suggestedMax: 150,
      title: { display: true, text: 'ms', color: '#2a4a6a', font:{family:'Share Tech Mono',size:9} }
    }
  }, plugins: { ...chartDefaults.plugins, legend: {
    display: true, position: 'top',
    labels: { color: '#3a5070', font:{family:'Share Tech Mono',size:9}, boxWidth:12, padding:16 }
  }}}
});

const lossCtx = document.getElementById('loss-chart').getContext('2d');
const lossChart = new Chart(lossCtx, {
  type: 'line',
  data: { labels: [], datasets: [{ ...makeDataset(AMBER), label: 'Loss %' }] },
  options: { ...chartDefaults, scales: { ...chartDefaults.scales,
    y: { ...chartDefaults.scales.y, min: 0, max: 100 }
  }}
});

function pushData(chart, labels, ...datasets) {
  chart.data.labels = labels;
  datasets.forEach((d, i) => { chart.data.datasets[i].data = d; });
  chart.update('active');
}

// ── Helpers ──────────────────────────────────────────────────────────────────
function fmtMs(v) { return v == null ? '—' : Math.round(v).toString(); }

function pingClass(v) {
  if (v == null) return '';
  if (v < 40)  return 'val-good';
  if (v < 100) return 'val-ok';
  if (v < 200) return 'val-warn';
  return 'val-bad';
}
function lossClass(v) {
  if (v == null) return '';
  if (v === 0)  return 'val-good';
  if (v < 5)   return 'val-ok';
  if (v < 15)  return 'val-warn';
  return 'val-bad';
}
function dnsClass(v) {
  if (v == null) return '';
  if (v < 50)  return 'val-good';
  if (v < 150) return 'val-ok';
  if (v < 400) return 'val-warn';
  return 'val-bad';
}
function httpClass(v) {
  if (v == null) return '';
  if (v < 300)  return 'val-good';
  if (v < 800)  return 'val-ok';
  if (v < 2000) return 'val-warn';
  return 'val-bad';
}

function setCard(id, value, cls) {
  const el = document.getElementById(id);
  el.textContent = value;
  el.className = 'card-value ' + cls;
}

function speedContext(mbps, type) {
  if (mbps == null) return '';
  if (type === 'dl') {
    if (mbps >= 100) return '✅ Excellent — streaming 4K, no issues';
    if (mbps >= 25)  return '✅ Good — HD streaming, video calls fine';
    if (mbps >= 10)  return '⚠️ Fair — HD OK, 4K may buffer';
    if (mbps >= 5)   return '⚠️ Slow — SD only, calls may struggle';
    return '❌ Very slow — basic browsing only';
  } else {
    if (mbps >= 20)  return '✅ Excellent — multi-person video calls OK';
    if (mbps >= 10)  return '✅ Good — HD video calls fine';
    if (mbps >= 5)   return '⚠️ Fair — single video call OK';
    if (mbps >= 2)   return '⚠️ Slow — video calls may struggle';
    return '❌ Very slow — may affect video calls';
  }
}

// ── ISP Info ─────────────────────────────────────────────────────────────────
async function loadISPInfo() {
  try {
    const r = await fetch('/isp-info');
    const d = await r.json();
    document.getElementById('isp-ip').textContent       = d.ip || '—';
    document.getElementById('isp-name').textContent     = d.isp || '—';
    const loc = [d.city, d.region, d.country].filter(Boolean).join(', ');
    document.getElementById('isp-location').textContent = loc || '—';
    document.getElementById('isp-tz').textContent       = d.timezone || '—';
  } catch(e) {
    document.getElementById('isp-ip').textContent   = 'Unavailable';
    document.getElementById('isp-name').textContent = 'Could not fetch';
  }
}

// ── Speed Test ────────────────────────────────────────────────────────────────
let speedRunning = false;

async function startSpeedTest() {
  if (speedRunning) return;
  speedRunning = true;

  const btn      = document.getElementById('run-speedtest-btn');
  const status   = document.getElementById('speed-status');
  const progress = document.getElementById('speed-progress');
  const dlVal    = document.getElementById('dl-val');
  const ulVal    = document.getElementById('ul-val');
  const dlCtx    = document.getElementById('dl-ctx');
  const ulCtx    = document.getElementById('ul-ctx');
  const dlBox    = document.getElementById('dl-box');
  const ulBox    = document.getElementById('ul-box');

  btn.disabled = true;
  btn.textContent = '⏳ TESTING…';
  dlVal.textContent = '—'; ulVal.textContent = '—';
  dlCtx.textContent = ''; ulCtx.textContent = '';
  dlBox.classList.add('active'); ulBox.classList.remove('active');
  progress.style.width = '0%';

  // Animate progress bar while waiting
  status.textContent = '⬇  Measuring download speed (10 MB)…';
  let prog = 0;
  const tick = setInterval(() => {
    prog = Math.min(prog + 1.2, 48);
    progress.style.width = prog + '%';
  }, 400);

  try {
    const r   = await fetch('/speedtest', { method: 'POST' });
    const res = await r.json();

    clearInterval(tick);
    progress.style.width = '100%';

    if (res.download_mbps != null) {
      dlVal.textContent = res.download_mbps.toFixed(1);
      dlCtx.textContent = speedContext(res.download_mbps, 'dl');
      dlBox.classList.remove('active');
    } else {
      dlVal.textContent = 'ERR';
      dlCtx.textContent = 'Download test failed';
    }

    if (res.upload_mbps != null) {
      ulVal.textContent = res.upload_mbps.toFixed(1);
      ulCtx.textContent = speedContext(res.upload_mbps, 'ul');
      ulBox.classList.remove('active');
    } else {
      ulVal.textContent = 'ERR';
      ulCtx.textContent = 'Upload test failed';
    }

    status.textContent = res.error
      ? '⚠️ Partial result: ' + res.error
      : `✅ Test complete · ${new Date().toLocaleTimeString('en-GB')}`;
  } catch(e) {
    clearInterval(tick);
    status.textContent = '❌ Speed test failed — check your connection.';
    progress.style.width = '0%';
  }

  btn.disabled = false;
  btn.textContent = '▶ RUN SPEED TEST';
  speedRunning = false;
}

// ── Event log ─────────────────────────────────────────────────────────────────
let prevQuality = null;
const logList = document.getElementById('log-list');

function addLog(msg, type='') {
  const li = document.createElement('li');
  if (type) li.className = 'log-' + type;
  const ts = new Date().toLocaleTimeString('en-GB');
  li.innerHTML = `<span class="log-ts">${ts}</span><span class="log-msg">${msg}</span>`;
  logList.prepend(li);
  while (logList.children.length > 40) logList.removeChild(logList.lastChild);
}

// ── Host rows ─────────────────────────────────────────────────────────────────
const hostRowsEl = document.getElementById('host-rows');
const hostState  = {};

function updateHosts(hosts) {
  for (const [name, data] of Object.entries(hosts)) {
    if (!hostState[name]) {
      const row = document.createElement('div');
      row.className = 'host-row';
      row.id = 'hrow-' + name;
      row.innerHTML = `
        <span class="host-name">${name}</span>
        <div class="host-bar-wrap"><div class="host-bar" id="hbar-${name}" style="width:0%"></div></div>
        <span class="host-ping" id="hping-${name}">—</span>
        <span class="host-loss" id="hloss-${name}">— %</span>`;
      hostRowsEl.appendChild(row);
      hostState[name] = true;
    }
    const pingEl = document.getElementById('hping-' + name);
    const lossEl = document.getElementById('hloss-' + name);
    const barEl  = document.getElementById('hbar-'  + name);

    if (!data) {
      pingEl.textContent = 'TIMEOUT'; pingEl.style.color = RED;
      lossEl.textContent = '100%';    lossEl.style.color = RED;
      barEl.style.width  = '0%';      barEl.style.background = RED;
    } else {
      const ms = Math.round(data.avg), loss = data.loss;
      pingEl.textContent = ms + ' ms';
      pingEl.style.color = ms < 50 ? GREEN : ms < 150 ? ACCENT : AMBER;
      lossEl.textContent = loss.toFixed(0) + '%';
      lossEl.style.color = loss === 0 ? GREEN : loss < 10 ? AMBER : RED;
      barEl.style.width      = Math.min(100, (ms / 300) * 100) + '%';
      barEl.style.background = ms < 50 ? GREEN : ms < 150 ? ACCENT : AMBER;
    }
  }
}

// ── Recommendations engine ────────────────────────────────────────────────────
const recGrid = document.getElementById('rec-grid');
const dlBtn   = document.getElementById('download-log-btn');

function buildRecs(d) {
  const recs = [];
  const ping = d.ping_avg, loss = d.packet_loss,
        jitt = d.jitter,   dns  = d.dns_time, http = d.http_time;

  if (d.quality === 'EXCELLENT' || d.quality === 'GOOD') {
    recs.push({ sev: 'good', icon: '✅', heading: 'Your connection looks healthy',
      body: `Latency ${Math.round(ping)} ms · ${loss.toFixed(0)}% packet loss · No action needed.`,
      steps: ['Keep this monitor running to catch future issues early.',
              'If pages feel slow, try clearing your browser cache.'] });
  }

  if (ping != null && ping > 100) {
    const sev = ping > 200 ? 'critical' : 'warn';
    recs.push({ sev, icon: '🐢', heading: 'High latency detected',
      body: `Your ping is ${Math.round(ping)} ms. Ideal is below 50 ms. This causes lag in video calls and gaming.`,
      steps: [
        'Move closer to your Wi-Fi router, or use an Ethernet cable.',
        'Pause any large downloads or video streams on other devices.',
        'Restart your router: unplug it, wait 30 seconds, plug back in.',
        'Check if many devices are using the network simultaneously.',
        ping > 250 ? 'If this persists, contact your ISP — high latency can indicate a line fault.' : null,
      ].filter(Boolean) });
  }

  if (loss != null && loss > 2) {
    const sev = loss > 15 ? 'critical' : 'warn';
    recs.push({ sev, icon: '📦', heading: `Packet loss: ${loss.toFixed(1)}%`,
      body: loss > 15
        ? 'Severe packet loss — your connection is dropping a significant portion of data. Disconnections and buffering will occur.'
        : 'Some packets are being lost in transit. Calls and streams may stutter.',
      steps: [
        'Restart your router and modem (unplug both, wait 30s, plug modem first then router).',
        'Check your network cable if using Ethernet — look for kinks or damage.',
        'On Wi-Fi: try changing your router\'s Wi-Fi channel in router settings.',
        loss > 10 ? '⚠️ If loss stays above 10% after restarting, call your ISP — this often means a faulty cable or port at their end.' : null,
      ].filter(Boolean) });
  }

  if (jitt != null && jitt > 50) {
    recs.push({ sev: 'warn', icon: '📶', heading: 'Unstable connection (high jitter)',
      body: `Jitter is ${Math.round(jitt)} ms. High jitter means your connection speed is inconsistent — video calls will feel choppy.`,
      steps: [
        'Switch from Wi-Fi to a wired Ethernet connection if possible.',
        'Reduce the number of devices actively using the network.',
        'Check if your router is overheating — ensure it has ventilation.',
        'Try connecting to 5 GHz instead of 2.4 GHz Wi-Fi (faster but shorter range).',
      ] });
  }

  if (dns != null && dns > 200) {
    recs.push({ sev: dns > 400 ? 'warn' : 'info', icon: '🔍', heading: 'Slow DNS resolution',
      body: `Domain lookups are taking ${Math.round(dns)} ms. This makes every new website feel slow to start loading.`,
      steps: [
        'Try switching to a faster DNS server — this is free and takes 2 minutes.',
        'Windows: Settings → Network → Change adapter options → IPv4 Properties.',
        'Set Preferred DNS to 1.1.1.1 (Cloudflare) or 8.8.8.8 (Google).',
      ] });
  }

  if (http != null && http > 1500) {
    recs.push({ sev: 'warn', icon: '🌐', heading: 'Slow web response times',
      body: `Websites are responding in ~${Math.round(http)} ms. Pages will feel slow even when ping looks OK.`,
      steps: [
        'Run the Speed Test above to check your actual download speed.',
        'Check if a background app (cloud backup, Windows Update) is consuming bandwidth.',
        'Try restarting your router.',
        http > 3000 ? 'If speeds are far below your ISP plan, call them.' : null,
      ].filter(Boolean) });
  }

  const needsISP = (loss > 15) || (ping > 300) || (d.quality === 'CRITICAL' && loss > 10);
  if (needsISP) {
    recs.push({ sev: 'critical', icon: '📞', heading: 'Consider calling your ISP',
      body: 'Your connection quality is seriously degraded. After trying the steps above, if problems persist, the issue is likely on your ISP\'s infrastructure.',
      steps: [
        'Download the log file (button above) — give it to your ISP as evidence.',
        'Note the time the issue started, and whether it affects all devices or just one.',
        'Ask them to run a line test and check for faults in your area.',
        'Request a technician visit if remote tests come back clean.',
      ] });
    dlBtn.classList.add('urgent');
  } else {
    dlBtn.classList.remove('urgent');
  }

  recGrid.innerHTML = '';
  for (const r of recs) {
    const stepsHtml = (r.steps || []).map(s => `<li>${s}</li>`).join('');
    recGrid.innerHTML += `
      <div class="rec-card severity-${r.sev}">
        <span class="rec-icon">${r.icon}</span>
        <div class="rec-heading">${r.heading}</div>
        <div class="rec-body">${r.body}
          ${stepsHtml ? `<ul class="rec-steps">${stepsHtml}</ul>` : ''}
        </div>
      </div>`;
  }
}

// ── SSE connection ─────────────────────────────────────────────────────────────
function connect() {
  const es = new EventSource('/stream');
  addLog('Connecting to monitor stream…', '');

  es.onmessage = (e) => {
    const d = JSON.parse(e.data);

    setCard('v-ping',   fmtMs(d.ping_avg),   pingClass(d.ping_avg));
    setCard('v-loss',   d.packet_loss != null ? d.packet_loss.toFixed(1) : '—', lossClass(d.packet_loss));
    setCard('v-jitter', fmtMs(d.jitter),      pingClass(d.jitter));
    setCard('v-dns',    fmtMs(d.dns_time),    dnsClass(d.dns_time));
    setCard('v-http',   fmtMs(d.http_time),   httpClass(d.http_time));
    setCard('v-quality', d.quality || '—', '');

    const pRange = document.getElementById('v-ping-range');
    if (d.ping_min != null) pRange.textContent = `min/max: ${Math.round(d.ping_min)}/${Math.round(d.ping_max)} ms`;

    const badge = document.getElementById('status-badge');
    badge.textContent = d.quality;
    badge.className   = 'badge-' + (d.quality || 'NO SIGNAL');

    fetch('/history').then(r => r.json()).then(h => {
      const labels = h.timestamps.map((t,i) => i);
      pushData(latencyChart, labels, h.ping_avg, h.ping_min, h.ping_max);
      pushData(lossChart,    labels, h.packet_loss);
    });

    if (d.hosts) updateHosts(d.hosts);
    buildRecs(d);

    if (d.quality !== prevQuality) {
      const type = d.quality === 'EXCELLENT' || d.quality === 'GOOD' ? 'good'
                 : d.quality === 'FAIR' ? 'warn'
                 : d.quality === 'POOR' || d.quality === 'CRITICAL' ? 'bad' : '';
      if (prevQuality !== null) addLog(`Quality changed: ${prevQuality} → ${d.quality}`, type);
      prevQuality = d.quality;
    }

    if (d.packet_loss > 5) addLog(`Packet loss: ${d.packet_loss.toFixed(1)}%`, d.packet_loss > 15 ? 'bad' : 'warn');
    if (d.ping_avg > 200)  addLog(`High latency: ${Math.round(d.ping_avg)} ms`, 'warn');
  };

  es.onerror = () => {
    addLog('Stream disconnected — retrying…', 'warn');
    es.close();
    setTimeout(connect, 3000);
  };
}

// ── Clock ─────────────────────────────────────────────────────────────────────
function tickClock() {
  document.getElementById('clock').textContent = new Date().toLocaleTimeString('en-GB');
}
setInterval(tickClock, 1000);
tickClock();

// ── Kick off ──────────────────────────────────────────────────────────────────
loadISPInfo();
connect();
</script>
</body>
</html>
"""

# ─── SSE & API routes ─────────────────────────────────────────────────────────
import queue as _queue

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
                    data = q.get(timeout=30)
                    yield data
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

@app.route("/isp-info")
def isp_info():
    return jsonify(get_isp_info())

@app.route("/speedtest", methods=["POST"])
def speedtest():
    # Run in a thread so Flask doesn't block, but we wait for the result
    result_box = {}
    def _run():
        result_box["r"] = run_speedtest()
    t = threading.Thread(target=_run)
    t.start()
    t.join(timeout=65)
    if "r" not in result_box:
        return jsonify({"download_mbps": None, "upload_mbps": None, "error": "Timed out"})
    res = result_box["r"]
    log_event("INFO", "Speed test",
              {"download_mbps": res.get("download_mbps"),
               "upload_mbps":   res.get("upload_mbps")})
    return jsonify(res)

@app.route("/latest")
def get_latest():
    with state_lock:
        return jsonify(dict(latest))

@app.route("/download-log")
def download_log():
    from flask import make_response
    with event_log_lock:
        lines = ["NET▸PULSE Internet Quality Log",
                 f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
                 "="*60, ""]
        lines.append(f"{'TIMESTAMP':<25} {'LEVEL':<10} {'MESSAGE':<40} DETAILS")
        lines.append("-"*100)
        for e in event_log:
            details = {k: v for k, v in e.items()
                       if k not in ("ts", "level", "message") and v is not None}
            detail_str = "  ".join(f"{k}={v}" for k, v in details.items())
            lines.append(f"{e['ts']:<25} {e['level']:<10} {e['message']:<40} {detail_str}")
        content = "\n".join(lines)
    resp = make_response(content)
    fname = f"netpulse_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    resp.headers["Content-Disposition"] = f"attachment; filename={fname}"
    resp.headers["Content-Type"] = "text/plain"
    return resp

# ─── Entry point ──────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import webbrowser, sys

    print("\n" + "═"*52)
    print("  NET▸PULSE  Internet Quality Monitor")
    print("═"*52)
    print(f"  Monitoring {len(PING_HOSTS)} ping hosts · {POLL_INTERVAL}s intervals")
    print(f"  Dashboard → http://localhost:5555")
    print("  Press Ctrl+C to stop\n")

    # Start poller in background
    t = threading.Thread(target=poll_loop, daemon=True)
    t.start()

    # Give first poll a head start
    time.sleep(0.5)

    # Open browser
    webbrowser.open("http://localhost:5555")

    # Run Flask (threaded for SSE)
    app.run(host="127.0.0.1", port=5555, threaded=True, use_reloader=False)
