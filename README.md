# wifi-spectrum-monitor

A lightweight, zero-dependency, local-first **Wi-Fi Radar, Spectrum Analyzer, LAN Device & Security Monitor** for **Windows** and **Linux**, built with **Python 3** (standard library only) and vanilla **HTML / CSS / JS**.

Runs locally on `http://localhost:3456` — no cloud account, no telemetry, no `pip install`, no `npm install`.

---

## Features

- **Live Wi-Fi Radar & Proximity Tracker:** 1-second updates showing signal (`%` / `dBm`), estimated distance to your router, live movement status (*Moving closer / Moving away / Steady*), 30-second distance sparkline, room-environment path-loss presets, and 1-meter calibration.
- **Full-Width Animated Wi-Fi Spectrum Analyzer (2.4 GHz & 5 GHz):** Triggers a real hardware radio scan (`wlanapi.WlanScan` on Windows, `nmcli` on Linux), plots overlapping bell curves for all nearby Wi-Fi networks, excludes your own BSSID/SSID from neighbor interference, recommends the best channel, lists empty channels, and detects open (password-free) Wi-Fi networks.
- **LAN Device Discovery & Fingerprinting:** Native Layer-2 `SendARP` sweep (Windows) / ARP + SSDP/UPnP + NetBIOS + reverse DNS + port probing + IEEE OUI vendor lookup. Identifies routers, phones, smart TVs, PCs, printers, cameras, consoles, and NAS devices, lets you mark devices as **Mine** or **Suspicious**, and supports **Wake-on-LAN**.
- **Live Security Audit:** Checks Wi-Fi encryption (`WPA2/WPA3`), Windows Firewall profiles, system proxy hijack, DNS server, ARP spoofing (duplicate gateway MAC), and risky open LAN ports (`Telnet`, `FTP`, `ADB`, `RDP`, `VNC`).
- **Traffic, 24h History & Outage Log:** Live download/upload chart, active external TCP connections grouped by process, 24-hour signal & ping history with **CSV export**, and automatic outage logging.
- **Multi-Server Speed Test:** Measures download, upload, and latency across independent servers and auto-detects your current public IP & ISP.
- **Responsive UI, Dark/Light Theme & Bilingual (`EN` / `ქართული`).**

---

## Installation & Running

### Prerequisites
- **Python 3.10+** (uses only Python's built-in standard library — no `pip` packages needed)

### Clone the Repository
```bash
git clone https://github.com/Anri0x/wifi-spectrum-monitor.git
cd wifi-spectrum-monitor
```

---

### Windows
Double-click `start.bat`, or run in PowerShell / Command Prompt:
```powershell
python server.py
```
Then open **`http://localhost:3456`** in your browser.

> **Important for exact dBm & nearby Wi-Fi channels on Windows 11:**
> Open **Settings → Privacy & security → Location** and enable:
> 1. `Location services`
> 2. `Let apps access your location`
> 3. `Let desktop apps access your location`
>
> *(You can also click the **"Open Location settings"** button inside the dashboard.)*

---

### Linux (Ubuntu / Debian / Fedora / Arch)

1. *(Recommended)* Install `iw` and `network-manager` so the monitor can read exact Wi-Fi signal, channel, and nearby networks:
   ```bash
   # Ubuntu / Debian
   sudo apt update && sudo apt install -y python3 iw network-manager

   # Fedora
   sudo dnf install -y python3 iw NetworkManager

   # Arch Linux
   sudo pacman -S python iw networkmanager
   ```
2. Launch using the included script:
   ```bash
   chmod +x start.sh
   ./start.sh
   ```
   Or run directly:
   ```bash
   python3 server.py
   ```
3. Open **`http://localhost:3456`** in your browser.

*(Optional: change the port via `WIFI_MONITOR_PORT=8080 python3 server.py`.)*

---

## Project Structure

```text
wifi-spectrum-monitor/
├── server.py      # Cross-platform HTTP server, native metrics, SendARP & speed test
├── extras.py      # Device classifier, security audit, WlanScan spectrum, history & WoL
├── index.html     # Dashboard layout
├── style.css      # Responsive dark/light theme, Radar & Spectrum styles
├── app.js         # Live Canvas Radar, Spectrum Analyzer, charts & UI logic
├── i18n.js        # English (EN) & Georgian (KA) translations
├── start.bat      # Windows launcher
├── start.sh       # Linux launcher
├── .gitignore     # Excludes local history, events & device cache
└── LICENSE        # MIT License
```

---

## Privacy & Security

- Binds strictly to `127.0.0.1:3456` and rejects non-localhost `Host` headers.
- All local history (`history.json`), outage logs (`events.json`), and device memory (`devices_known.json`) stay on your machine and are excluded by `.gitignore`.
- External requests are made only when running the **Speed Test** or on first startup to cache the public IEEE OUI vendor database (`oui.csv`).

---

## გაშვების ინსტრუქცია (ქართულად)

- **Windows:** ორჯერ დააკლიკეთ `start.bat`-ს ან ტერმინალში გაუშვით `python server.py` და გახსენით `http://localhost:3456`. *(ზუსტი `dBm`-სა და მეზობლების არხებისთვის ჩართეთ Windows Location პარამეტრებში სამივე გადამრთველი).*
- **Linux:** დააყენეთ `python3`, `iw`, `network-manager`, შემდეგ გაუშვით:
  ```bash
  chmod +x start.sh
  ./start.sh
  ```
  და გახსენით `http://localhost:3456`.
