# NET-PULSE

A real-time internet quality monitor that runs entirely on your local machine and displays a live diagnostic dashboard in your browser. Built with Python and Flask, with no external dependencies beyond a standard pip install.

---

## Features

- **Live metrics** updated every 3 seconds: latency (avg / min / max), packet loss, jitter, DNS resolution time, and HTTP response time
- **Overall signal quality grade**: EXCELLENT, GOOD, FAIR, POOR, or CRITICAL
- **Speed test**: on-demand download and upload speed measurement via Cloudflare's infrastructure
- **ISP information**: your public IP address, ISP name, approximate location, and timezone, fetched on load
- **Per-host breakdown**: individual ping results to Cloudflare (1.1.1.1), Google DNS (8.8.8.8), and OpenDNS (208.67.222.222)
- **Live charts**: scrolling history graphs for latency (avg / min / max) and packet loss
- **Recommendations panel**: plain-English, contextual advice that updates in real time based on your current metrics
- **Event log**: timestamped record of quality changes, latency spikes, and packet loss events during the session
- **Downloadable log file**: exports a full timestamped `.txt` report useful when contacting your ISP
- **Tooltips**: hover over any metric, chart, or section title for an explanation of what it means
- **Windows, macOS, and Linux** compatible

---

## Screenshots

> Dashboard running in browser at `http://localhost:5555`

<img width="1966" height="1952" alt="FireShot Capture 013 - NET PULSE — Internet Monitor -  localhost" src="https://github.com/user-attachments/assets/baf72cb4-f5e2-4f31-9d52-73fce7a7bef8" />


---

## Requirements

- Python 3.8 or higher
- A working internet connection (to monitor)

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/net-pulse.git
cd net-pulse
```

### 2. Install dependencies

Standard pip:
```bash
pip install -r requirements.txt
```

Using Anaconda (recommended on Windows):

Open **Anaconda Prompt**, then:
```bash
pip install -r requirements.txt
```

---

## Usage

```bash
python internet_monitor.py
```

Your browser will open automatically at `http://localhost:5555`.

Press `Ctrl+C` in the terminal to stop the monitor.

---

## Running the Speed Test

Once the dashboard is open, scroll to the **Speed Test** panel and click **Run Speed Test**. The test downloads 10 MB and uploads 5 MB using Cloudflare's speed test servers. It takes approximately 20-30 seconds to complete and will not interfere with the live monitoring.

---

## Downloading a Log

Click the **Download Log** button in the Recommendations panel at any time to export a `.txt` file containing every reading, quality change, and anomaly recorded during the current session. This file is useful to send to your ISP when reporting a persistent connection issue.

---

## Configuration

At the top of `internet_monitor.py`, a small config block lets you adjust the monitoring behaviour:

```python
POLL_INTERVAL   = 3    # seconds between checks (minimum recommended: 2)
HISTORY_POINTS  = 120  # number of data points kept in memory (~6 min at 3s)
```

You can also add or remove ping hosts and HTTP targets in the same section:

```python
PING_HOSTS = [
    {"name": "Cloudflare",  "host": "1.1.1.1"},
    {"name": "Google DNS",  "host": "8.8.8.8"},
    {"name": "OpenDNS",     "host": "208.67.222.222"},
]
```

---

## How Metrics Are Calculated

| Metric | Method | Good | Fair | Poor |
|---|---|---|---|---|
| Latency (avg) | ICMP ping average across all hosts | < 50 ms | < 150 ms | > 200 ms |
| Packet loss | % of pings that received no reply | 0% | < 5% | > 15% |
| Jitter | Difference between min and max ping | < 20 ms | < 60 ms | > 100 ms |
| DNS resolve | `socket.getaddrinfo()` across 3 domains | < 50 ms | < 150 ms | > 400 ms |
| HTTP response | `HEAD` request to Google and Cloudflare | < 300 ms | < 800 ms | > 2000 ms |

The overall signal quality grade is derived from latency and packet loss combined.

---

## Architecture

```
internet_monitor.py
  |
  +-- Flask web server          (serves dashboard HTML + API routes)
  |     |-- /                   Dashboard HTML + JS
  |     |-- /stream             Server-Sent Events (live data push)
  |     |-- /history            JSON history for chart updates
  |     |-- /latest             JSON snapshot of most recent reading
  |     |-- /isp-info           Fetches public IP + ISP from ipapi.co
  |     |-- /speedtest          Runs download/upload test via Cloudflare
  |     +-- /download-log       Exports session log as .txt
  |
  +-- Background polling thread (runs every POLL_INTERVAL seconds)
        |-- ping_host()         ICMP ping via system ping command
        |-- measure_dns()       DNS resolution timing
        +-- measure_http()      HTTP HEAD request timing
```

All processing happens on your machine. The only outbound connections made are:
- ICMP pings to `1.1.1.1`, `8.8.8.8`, `208.67.222.222`
- DNS lookups for `google.com`, `github.com`, `cloudflare.com`
- HTTP HEAD requests to `https://www.google.com` and `https://www.cloudflare.com`
- One request to `https://ipapi.co/json/` on startup for ISP info
- Speed test requests to `https://speed.cloudflare.com` when triggered manually

---

## Privacy

This tool runs entirely on your local machine at `127.0.0.1:5555`. No monitoring data, readings, or logs are ever sent anywhere. The only external requests made are the standard network checks listed above, which are the same connections the tool is measuring.

---

## Powered By

| Component | Role |
|---|---|
| Python + Flask | Local web server and background monitoring |
| Chart.js | Real-time latency and packet loss graphs |
| ipapi.co | Public IP address and ISP name lookup |
| Cloudflare Speed | Download and upload speed test infrastructure |

---

## Contributing

Contributions are welcome. If you find a bug or have a feature request, please open an issue. Pull requests should include a clear description of the change.

Some ideas for future improvements:
- Persistent log storage across sessions (SQLite)
- Email or desktop notification when quality drops below a threshold
- Export charts as PNG
- Dark / light theme toggle
- Configurable alert thresholds via a settings UI

---

## License

MIT License. See [LICENSE](LICENSE) for details.
