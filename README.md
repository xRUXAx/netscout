# 🔍 NetScout — Professional Network Scanner

<p align="center">
  <img src="https://img.shields.io/badge/version-3.0.0-blue?style=for-the-badge" />
  <img src="https://img.shields.io/badge/python-3.8+-yellow?style=for-the-badge&logo=python" />
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey?style=for-the-badge" />
  <img src="https://img.shields.io/badge/license-MIT-green?style=for-the-badge" />
</p>

> **NetScout** is a professional network scanning and reconnaissance tool written in Python 3.
> It combines TCP/UDP port scanning, OS fingerprinting, printer detection, ARP scanning,
> DNS enumeration and traceroute into a single interactive terminal application with a
> beautiful Rich-powered UI.

```
  ███╗   ██╗███████╗████████╗███████╗ ██████╗ ██████╗ ██╗   ██╗████████╗
  ████╗  ██║██╔════╝╚══██╔══╝██╔════╝██╔════╝██╔═══██╗██║   ██║╚══██╔══╝
  ██╔██╗ ██║█████╗     ██║   ███████╗██║     ██║   ██║██║   ██║   ██║
  ██║╚██╗██║██╔══╝     ██║   ╚════██║██║     ██║   ██║██║   ██║   ██║
  ██║ ╚████║███████╗   ██║   ███████║╚██████╗╚██████╔╝╚██████╔╝   ██║
  ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚══════╝ ╚═════╝ ╚═════╝  ╚═════╝    ╚═╝
  Professional Network Scanner v3.0.0  •  Use responsibly & only on authorized networks
```

---

## ✨ Features

| Module | Description |
|---|---|
| **TCP/UDP Scan** | 100+ ports with banner grabbing, risk classification (LOW / MEDIUM / HIGH / CRITICAL) |
| **OS Fingerprint** | TTL-based OS detection (Linux, Windows, Cisco, macOS…) |
| **Ping Sweep** | Multi-threaded host discovery across a subnet — **auto-detects your network** |
| **ARP Scan** | Layer-2 scan with MAC vendor lookup (HP, Canon, Cisco, Apple, and more) |
| **🖨 Printer Scanner** | Finds printers via RAW/LPD/IPP ports, SNMP (model + toner levels + page count) and mDNS/Bonjour |
| **⚡ Auto Multi-Sweep** | Scans ALL detected network interfaces simultaneously |
| **Traceroute** | Full hop-by-hop route to any destination |
| **DNS Enumeration** | A/MX/NS/TXT records + subdomain brute-force |
| **Vuln Hints** | Highlights known-dangerous open ports (EternalBlue, BlueKeep, Redis, etc.) |
| **JSON Export** | Save printer scan results to a timestamped JSON file |

---

## 🚀 Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/netscout.git
cd netscout

# 2. Install required dependency
pip install rich

# 3. Install optional (but recommended) dependencies
pip install pysnmp netifaces

# 4. Run
python netscout.py
```

> On Linux/macOS, run with `sudo` for full ARP and ICMP capabilities.

---

## 📦 Dependencies

| Package | Required | Purpose |
|---|---|---|
| `rich` | ✅ Yes | Terminal UI — tables, progress bars, colors |
| `pysnmp` | ⚡ Recommended | SNMP queries: printer model, toner levels, page count |
| `netifaces` | ⚡ Recommended | Reliable multi-interface network auto-detection |
| `arp-scan` | 🔧 Optional | System tool for deeper ARP scanning (`sudo apt install arp-scan`) |

---

## 🖥 Usage

### Interactive menu (recommended)

```bash
python netscout.py
```

At startup, NetScout **automatically detects** all active network interfaces and displays them.
If multiple interfaces are found, you can choose which one to scan — or scan all at once.

### Command line

```bash
# Full TCP scan of a host
python netscout.py scan 192.168.1.1

# Custom port range with 200 threads
python netscout.py scan 192.168.1.1 -p 1-1024 -t 200

# Ping sweep (auto-detects your network)
python netscout.py sweep

# Ping sweep on a specific CIDR
python netscout.py sweep 192.168.1.0/24

# Find all printers (auto-detects network)
python netscout.py printers

# Find printers on a specific subnet
python netscout.py printers 10.0.0.0/24

# Sweep ALL detected networks at once
python netscout.py autosweep

# ARP scan (auto-detects network)
python netscout.py arp

# Traceroute
python netscout.py traceroute 8.8.8.8

# DNS enumeration + subdomain brute-force
python netscout.py dns example.com

# Show local interfaces and detected networks
python netscout.py ifaces
```

---

## 🖨 Printer Scanner

NetScout v3.0 introduces a dedicated printer discovery module that combines four detection methods:

1. **TCP ports** — 9100 (RAW/JetDirect), 515 (LPD/LPR), 631 (IPP), 80/443 (Web UI), 161 (SNMP)
2. **SNMP v1/v2c** — model name, manufacturer, total page count, toner levels (K/C/M/Y)
3. **HTTP/HTTPS** — extracts model from embedded web interface title
4. **mDNS/Bonjour** — passive discovery via multicast (no port scanning required, finds modern/Apple printers)

Example output:
```
┌─────────────────────────────────────────────────────────────┐
│  🖨  Printers found — 192.168.1.0/24                        │
├────────────────┬──────────────────────┬──────────────────────┤
│ 192.168.1.20   │ hp-laserjet-m404.lan │ HP LaserJet Pro M404 │
│   Ports        │ 9100(RAW) 80 161     │                      │
│   Toner K      │ ████████░░  82%      │ Pages: 12,450        │
└────────────────┴──────────────────────┴──────────────────────┘
```

---

## 🌐 Auto Network Detection

NetScout automatically detects your local network using a 5-method cascade:

1. `netifaces` Python library (most reliable, all platforms)
2. `ip addr show` (modern Linux)
3. `ifconfig` (macOS / legacy Linux)
4. `ipconfig /all` (Windows — supports Spanish and English output)
5. Socket fallback (always works)

When multiple interfaces are active (e.g. WiFi + Ethernet + VPN), a selection table is shown:

```
  Redes detectadas:
  # │ Interface   │ Local IP       │ Network
  1 │ wlan0       │ 192.168.1.45   │ 192.168.1.0/24
  2 │ eth0        │ 10.0.0.12      │ 10.0.0.0/24
  Elige red [1-2] o 'a' para todas:
```

---

## ⚠️ Legal Disclaimer

**NetScout is intended for authorized network diagnostics and security auditing only.**

Using this tool against networks or systems you do not own or have explicit written
permission to test may be **illegal** and is strictly prohibited. The author assumes
no liability for misuse.

Always obtain proper authorization before scanning any network.

---

## 📄 License

This project is licensed under the **MIT License** — see [LICENSE](LICENSE) for details.

---

## 🤝 Contributing

Pull requests are welcome. For major changes, please open an issue first to discuss
what you would like to change.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request
