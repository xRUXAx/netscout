# Changelog

All notable changes to NetScout are documented here.

---

## [3.0.0] — 2025-05-27

### Added
- **Auto network detection** on all modules (Ping Sweep, ARP, Printer Scan, Auto Sweep)
  — no more manual CIDR input. Supports Linux, macOS and Windows via 5-method cascade
- **Dedicated Printer Scanner** (menu option 11 / `printers` subcommand)
  - TCP port detection: 9100 (RAW/JetDirect), 515 (LPD), 631 (IPP)
  - SNMP v1/v2c: model name, manufacturer, total page count, toner levels (K/C/M/Y)
  - HTTP/HTTPS: model from embedded web interface
  - mDNS/Bonjour: passive multicast discovery (finds Apple and modern printers)
  - Visual toner bars with colour coding (green > 50%, yellow > 20%, red ≤ 20%)
- **Auto Multi-Network Sweep** (menu option 12 / `autosweep` subcommand)
  — sweeps all detected interfaces at once
- **MAC vendor lookup** — ARP scan now identifies manufacturers (HP, Canon, Epson,
  Brother, Xerox, Cisco, Apple, Raspberry Pi, and more)
- **JSON export** — printer scan results can be saved to a timestamped JSON file
- New CLI subcommands: `printers`, `autosweep`; `sweep` and `arp` now accept optional CIDR
- Interface info panel shows auto-detected scannable networks with host count
- `prompt_network_selection()` helper shared across all auto-detect modules

### Changed
- Version bumped to 3.0.0
- `run_discovery()` — network parameter is now optional (auto-detects if omitted)
- `run_arp_scan()` — network parameter is now optional; enriches results with vendor
- `run_interfaces()` — also displays auto-detected CIDR networks table
- Interactive menu updated with options 11 and 12, and detected networks panel on startup
- Default thread count raised from 50 → 60 for sweep operations

---

## [2.1.0] — Initial public release

### Features
- TCP port scanner with banner grabbing (100+ ports)
- UDP scan with protocol-specific probes (DNS, NTP, SNMP)
- OS fingerprinting via TTL heuristics
- Ping sweep / host discovery
- ARP scan (arp-scan + arp -a fallback)
- Traceroute (traceroute / tracert)
- DNS enumeration + 30-prefix subdomain brute-force
- Vulnerability hints for 14 high-risk ports
- Rich-powered interactive menu
- Full CLI argument parser with subcommands
