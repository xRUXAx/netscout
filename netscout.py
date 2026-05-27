#!/usr/bin/env python3
"""
╔═══════════════════════════════════════════════════════╗
║              NetScout — Professional Network Scanner   ║
║         TCP/UDP • Banner Grab • OS Detect • ARP       ║
╚═══════════════════════════════════════════════════════╝
"""

import socket
import struct
import subprocess
import sys
import threading
import time
import ipaddress
import platform
import re
import random
import concurrent.futures
import os
import argparse
from datetime import datetime
from typing import Dict, List, Optional, Tuple

# ── Rich UI ────────────────────────────────────────────
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
from rich.text import Text
from rich.layout import Layout
from rich.live import Live
from rich.align import Align
from rich import box
from rich.rule import Rule
from rich.columns import Columns
from rich.markup import escape
import rich.traceback

rich.traceback.install()
console = Console()

# ══════════════════════════════════════════════════════
#  CONSTANTS & SERVICE DATABASE
# ══════════════════════════════════════════════════════

VERSION = "3.0.0"

BANNER = """
[bold cyan]
  ███╗   ██╗███████╗████████╗███████╗ ██████╗ ██████╗ ██╗   ██╗████████╗
  ████╗  ██║██╔════╝╚══██╔══╝██╔════╝██╔════╝██╔═══██╗██║   ██║╚══██╔══╝
  ██╔██╗ ██║█████╗     ██║   ███████╗██║     ██║   ██║██║   ██║   ██║   
  ██║╚██╗██║██╔══╝     ██║   ╚════██║██║     ██║   ██║██║   ██║   ██║   
  ██║ ╚████║███████╗   ██║   ███████║╚██████╗╚██████╔╝╚██████╔╝   ██║   
  ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚══════╝ ╚═════╝ ╚═════╝  ╚═════╝    ╚═╝   
[/bold cyan][dim]  Professional Network Scanner v{VERSION}  •  Use responsibly & only on authorized networks[/dim]
""".format(VERSION=VERSION)

# Common ports with service names and descriptions
SERVICE_DB: Dict[int, Dict] = {
    21:    {"name": "FTP",        "desc": "File Transfer Protocol",          "risk": "medium"},
    22:    {"name": "SSH",        "desc": "Secure Shell",                    "risk": "low"},
    23:    {"name": "Telnet",     "desc": "Unencrypted Remote Login",        "risk": "high"},
    25:    {"name": "SMTP",       "desc": "Simple Mail Transfer Protocol",   "risk": "medium"},
    53:    {"name": "DNS",        "desc": "Domain Name System",              "risk": "low"},
    67:    {"name": "DHCP",       "desc": "Dynamic Host Config (server)",    "risk": "medium"},
    68:    {"name": "DHCP",       "desc": "Dynamic Host Config (client)",    "risk": "low"},
    69:    {"name": "TFTP",       "desc": "Trivial File Transfer",           "risk": "high"},
    80:    {"name": "HTTP",       "desc": "HyperText Transfer Protocol",     "risk": "medium"},
    110:   {"name": "POP3",       "desc": "Post Office Protocol v3",        "risk": "medium"},
    111:   {"name": "RPC",        "desc": "Remote Procedure Call",           "risk": "medium"},
    119:   {"name": "NNTP",       "desc": "Network News Transfer",           "risk": "low"},
    123:   {"name": "NTP",        "desc": "Network Time Protocol",           "risk": "low"},
    135:   {"name": "MSRPC",      "desc": "Microsoft RPC",                   "risk": "high"},
    137:   {"name": "NetBIOS-NS", "desc": "NetBIOS Name Service",            "risk": "high"},
    138:   {"name": "NetBIOS-DG", "desc": "NetBIOS Datagram",               "risk": "high"},
    139:   {"name": "NetBIOS-SS", "desc": "NetBIOS Session Service",         "risk": "high"},
    143:   {"name": "IMAP",       "desc": "Internet Message Access Protocol","risk": "medium"},
    161:   {"name": "SNMP",       "desc": "Simple Network Mgmt Protocol",    "risk": "high"},
    162:   {"name": "SNMPTRAP",   "desc": "SNMP Trap",                       "risk": "medium"},
    179:   {"name": "BGP",        "desc": "Border Gateway Protocol",         "risk": "medium"},
    194:   {"name": "IRC",        "desc": "Internet Relay Chat",             "risk": "low"},
    389:   {"name": "LDAP",       "desc": "Lightweight Directory Access",    "risk": "medium"},
    443:   {"name": "HTTPS",      "desc": "HTTP over TLS/SSL",               "risk": "low"},
    445:   {"name": "SMB",        "desc": "Server Message Block",            "risk": "high"},
    465:   {"name": "SMTPS",      "desc": "SMTP over SSL",                   "risk": "low"},
    500:   {"name": "IKE",        "desc": "Internet Key Exchange (VPN)",     "risk": "low"},
    514:   {"name": "Syslog",     "desc": "System Logging",                  "risk": "medium"},
    515:   {"name": "LPD",        "desc": "Line Printer Daemon",             "risk": "medium"},
    587:   {"name": "SMTP-Sub",   "desc": "SMTP Mail Submission",            "risk": "low"},
    631:   {"name": "IPP",        "desc": "Internet Printing Protocol",      "risk": "medium"},
    636:   {"name": "LDAPS",      "desc": "LDAP over SSL",                   "risk": "low"},
    989:   {"name": "FTPS-D",     "desc": "FTP Data over TLS",               "risk": "low"},
    990:   {"name": "FTPS-C",     "desc": "FTP Control over TLS",            "risk": "low"},
    993:   {"name": "IMAPS",      "desc": "IMAP over SSL",                   "risk": "low"},
    995:   {"name": "POP3S",      "desc": "POP3 over SSL",                   "risk": "low"},
    1080:  {"name": "SOCKS",      "desc": "SOCKS Proxy",                     "risk": "medium"},
    1194:  {"name": "OpenVPN",    "desc": "OpenVPN",                         "risk": "low"},
    1433:  {"name": "MSSQL",      "desc": "Microsoft SQL Server",            "risk": "high"},
    1521:  {"name": "Oracle",     "desc": "Oracle Database",                 "risk": "high"},
    1723:  {"name": "PPTP",       "desc": "Point-to-Point Tunneling",        "risk": "medium"},
    2049:  {"name": "NFS",        "desc": "Network File System",             "risk": "high"},
    2181:  {"name": "ZooKeeper",  "desc": "Apache ZooKeeper",                "risk": "medium"},
    2375:  {"name": "Docker",     "desc": "Docker API (UNENCRYPTED)",        "risk": "critical"},
    2376:  {"name": "Docker-TLS", "desc": "Docker API (TLS)",                "risk": "medium"},
    3000:  {"name": "Dev-HTTP",   "desc": "Development HTTP Server",         "risk": "medium"},
    3306:  {"name": "MySQL",      "desc": "MySQL Database",                  "risk": "high"},
    3389:  {"name": "RDP",        "desc": "Remote Desktop Protocol",         "risk": "high"},
    4444:  {"name": "Metasploit", "desc": "Metasploit default listener",     "risk": "critical"},
    4848:  {"name": "GlassFish",  "desc": "GlassFish Admin Console",        "risk": "high"},
    5000:  {"name": "Flask/UPnP", "desc": "Flask Dev or UPnP",              "risk": "medium"},
    5432:  {"name": "PostgreSQL", "desc": "PostgreSQL Database",             "risk": "high"},
    5900:  {"name": "VNC",        "desc": "Virtual Network Computing",       "risk": "high"},
    5985:  {"name": "WinRM-HTTP", "desc": "Windows Remote Management",      "risk": "high"},
    5986:  {"name": "WinRM-HTTPS","desc": "Windows Remote Management SSL",  "risk": "medium"},
    6379:  {"name": "Redis",      "desc": "Redis In-Memory Database",        "risk": "critical"},
    6443:  {"name": "K8s-API",    "desc": "Kubernetes API Server",           "risk": "high"},
    7001:  {"name": "WebLogic",   "desc": "Oracle WebLogic Server",          "risk": "high"},
    8080:  {"name": "HTTP-Alt",   "desc": "Alternative HTTP / Proxy",        "risk": "medium"},
    8443:  {"name": "HTTPS-Alt",  "desc": "Alternative HTTPS",               "risk": "low"},
    8888:  {"name": "Jupyter",    "desc": "Jupyter Notebook",                "risk": "high"},
    9000:  {"name": "SonarQube",  "desc": "SonarQube / PHP-FPM",            "risk": "medium"},
    9090:  {"name": "Prometheus", "desc": "Prometheus Metrics",              "risk": "medium"},
    9200:  {"name": "Elasticsearch","desc": "Elasticsearch REST API",        "risk": "critical"},
    9300:  {"name": "ES-Trans",   "desc": "Elasticsearch Transport",         "risk": "high"},
    27017: {"name": "MongoDB",    "desc": "MongoDB Database",                "risk": "critical"},
    27018: {"name": "MongoDB-S",  "desc": "MongoDB Shard",                   "risk": "high"},
    50000: {"name": "Jenkins",    "desc": "Jenkins CI/CD",                   "risk": "high"},
}

TOP_100_PORTS = [
    21,22,23,25,53,69,80,110,111,119,123,135,137,139,143,
    161,179,194,389,443,445,465,500,514,515,587,631,636,989,990,
    993,995,1080,1194,1433,1521,1723,2049,2181,2375,2376,3000,
    3306,3389,4444,4848,5000,5432,5900,5985,5986,6379,6443,7001,
    8080,8443,8888,9000,9090,9200,9300,27017,27018,50000,
    # Extra common
    8000,8001,8008,8009,8181,8888,9001,9002,10000,10443,
    4000,4001,4002,5001,5601,5672,15672,6080,6081,6082
]

RISK_COLORS = {
    "low":      "green",
    "medium":   "yellow",
    "high":     "red",
    "critical": "bold red",
    "unknown":  "dim white",
}

# ══════════════════════════════════════════════════════
#  UTILITY FUNCTIONS
# ══════════════════════════════════════════════════════

def risk_badge(level: str) -> str:
    colors = {"low":"green","medium":"yellow","high":"red","critical":"bold red blink"}
    c = colors.get(level, "dim")
    return f"[{c}]{'▐'+level.upper()+'▌':^10}[/{c}]"

def port_state_color(state: str) -> str:
    return {"open":"bold green","closed":"dim red","filtered":"yellow"}.get(state,"white")

def resolve_host(host: str) -> Optional[str]:
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return None

def reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "N/A"

def get_local_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"

# ══════════════════════════════════════════════════════
#  AUTO NETWORK DETECTION  (multi-interface, cross-OS)
# ══════════════════════════════════════════════════════

def get_all_networks() -> List[Dict]:
    """
    Detecta TODAS las interfaces de red activas y sus redes CIDR.
    Soporta Linux, macOS y Windows. Devuelve lista de dicts:
      {interface, ip, network, prefix}
    """
    results = []

    # ── Método 1: netifaces (más fiable si está instalado) ──────────────────
    try:
        import netifaces  # type: ignore
        AF_INET = netifaces.AF_INET
        for iface in netifaces.interfaces():
            addrs = netifaces.ifaddresses(iface)
            if AF_INET not in addrs:
                continue
            for addr in addrs[AF_INET]:
                ip   = addr.get("addr", "")
                mask = addr.get("netmask", "255.255.255.0")
                if not ip or ip.startswith("127.") or ip.startswith("169.254."):
                    continue
                try:
                    net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
                    if net.num_addresses <= 2:
                        continue
                    results.append({
                        "interface": iface,
                        "ip":        ip,
                        "network":   str(net),
                        "prefix":    net.prefixlen,
                    })
                except ValueError:
                    pass
        if results:
            return _dedup_networks(results)
    except ImportError:
        pass

    # ── Método 2: ip addr (Linux moderno) ────────────────────────────────────
    try:
        out = subprocess.check_output(
            ["ip", "addr", "show"],
            encoding="utf-8", errors="ignore",
            stderr=subprocess.DEVNULL, timeout=5
        )
        iface = "unknown"
        for line in out.splitlines():
            m = re.match(r"^\d+:\s+(\S+):", line)
            if m:
                iface = m.group(1)
            cidr_m = re.search(r"\binet\s+([\d.]+/\d+)", line)
            if cidr_m:
                cidr = cidr_m.group(1)
                ip   = cidr.split("/")[0]
                if ip.startswith("127.") or ip.startswith("169.254."):
                    continue
                try:
                    net = ipaddress.IPv4Network(cidr, strict=False)
                    results.append({"interface": iface, "ip": ip,
                                    "network": str(net), "prefix": net.prefixlen})
                except ValueError:
                    pass
        if results:
            return _dedup_networks(results)
    except Exception:
        pass

    # ── Método 3: ifconfig (macOS / Linux legacy) ────────────────────────────
    try:
        out = subprocess.check_output(
            ["ifconfig"], encoding="utf-8", errors="ignore",
            stderr=subprocess.DEVNULL, timeout=5
        )
        iface = "unknown"
        for line in out.splitlines():
            m = re.match(r"^(\S+)", line)
            if m:
                iface = m.group(1).rstrip(":")
            cidr_m = re.search(
                r"\binet\s+([\d.]+)\s+netmask\s+(0x[\da-fA-F]+|[\d.]+)", line
            )
            if cidr_m:
                ip   = cidr_m.group(1)
                mask = cidr_m.group(2)
                if ip.startswith("127.") or ip.startswith("169.254."):
                    continue
                # macOS hex mask → dotted
                if mask.startswith("0x"):
                    try:
                        mask = socket.inet_ntoa(
                            int(mask, 16).to_bytes(4, "big")
                        )
                    except Exception:
                        mask = "255.255.255.0"
                try:
                    net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
                    results.append({"interface": iface, "ip": ip,
                                    "network": str(net), "prefix": net.prefixlen})
                except ValueError:
                    pass
        if results:
            return _dedup_networks(results)
    except Exception:
        pass

    # ── Método 4: ipconfig (Windows) ─────────────────────────────────────────
    try:
        out = subprocess.check_output(
            ["ipconfig"], encoding="cp850", errors="ignore", timeout=5
        )
        iface  = "unknown"
        tmp_ip = None
        for line in out.splitlines():
            m = re.match(r"^(\S.*):$", line)
            if m:
                iface  = m.group(1).strip()
                tmp_ip = None
            ip_m = re.search(
                r"(?:IPv4|IP)[^:]*:\s*([\d.]+)", line, re.IGNORECASE
            )
            mask_m = re.search(
                r"(?:Subnet|M[aá]scara)[^:]*:\s*([\d.]+)", line, re.IGNORECASE
            )
            if ip_m:
                tmp_ip = ip_m.group(1)
            if mask_m and tmp_ip:
                mask = mask_m.group(1)
                if not tmp_ip.startswith("127.") and not tmp_ip.startswith("169.254."):
                    try:
                        net = ipaddress.IPv4Network(f"{tmp_ip}/{mask}", strict=False)
                        results.append({"interface": iface, "ip": tmp_ip,
                                        "network": str(net), "prefix": net.prefixlen})
                    except ValueError:
                        pass
                tmp_ip = None
        if results:
            return _dedup_networks(results)
    except Exception:
        pass

    # ── Fallback final: socket ────────────────────────────────────────────────
    try:
        local = get_local_ip()
        net   = ".".join(local.split(".")[:3]) + ".0/24"
        results.append({"interface": "default", "ip": local,
                        "network": net, "prefix": 24})
    except Exception:
        results.append({"interface": "default", "ip": "192.168.1.1",
                        "network": "192.168.1.0/24", "prefix": 24})

    return results


def _dedup_networks(nets: List[Dict]) -> List[Dict]:
    seen   = set()
    unique = []
    for n in nets:
        if n["network"] not in seen:
            seen.add(n["network"])
            unique.append(n)
    return unique


def prompt_network_selection(label: str = "Ping Sweep") -> Optional[str]:
    """
    Detecta redes disponibles y deja al usuario elegir (o auto-selecciona si
    solo hay una).  Devuelve el CIDR seleccionado o None si cancela.
    """
    nets = get_all_networks()

    if not nets:
        console.print("[red]No se detectaron redes locales.[/red]")
        return None

    if len(nets) == 1:
        console.print(
            f"  [dim]Red detectada automáticamente:[/dim] "
            f"[bold yellow]{nets[0]['network']}[/bold yellow]  "
            f"[dim](iface: {nets[0]['interface']}, ip: {nets[0]['ip']})[/dim]"
        )
        return nets[0]["network"]

    # Múltiples interfaces → mostrar tabla y preguntar
    tbl = Table(title="Redes detectadas", box=box.SIMPLE, border_style="cyan",
                header_style="bold cyan")
    tbl.add_column("#",         width=4,  justify="right")
    tbl.add_column("Interfaz",  width=18)
    tbl.add_column("IP local",  width=18)
    tbl.add_column("Red (CIDR)", width=20)
    for i, n in enumerate(nets, 1):
        tbl.add_row(str(i), n["interface"], n["ip"], n["network"])
    console.print(tbl)

    choices = [str(i) for i in range(1, len(nets) + 1)] + ["a"]
    while True:
        sel = console.input(
            f"  [bold]Elige red [1-{len(nets)}] o [cyan]a[/cyan] para todas:[/bold] "
        ).strip().lower()
        if sel == "a":
            return "ALL"
        if sel in choices:
            return nets[int(sel) - 1]["network"]


# ══════════════════════════════════════════════════════
#  MAC VENDOR LOOKUP  (OUI — sin dependencias externas)
# ══════════════════════════════════════════════════════

# Prefijos OUI de fabricantes comunes (primeros 3 octetos del MAC)
_OUI_DB: Dict[str, str] = {
    "00:00:0c": "Cisco", "00:50:56": "VMware", "08:00:27": "VirtualBox",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi", "00:17:88": "Philips Hue",
    "18:b4:30": "Nest", "44:61:32": "Amazon Echo",
    "fc:65:de": "HP",   "00:1b:78": "HP",   "3c:d9:2b": "HP",
    "a0:d3:c1": "HP",   "84:3a:4b": "HP",   "00:25:b3": "HP",
    "00:00:48": "Epson","00:26:ab": "Epson","00:1e:8f": "Epson",
    "00:04:00": "Lexmark","00:0a:27": "Apple","00:1c:b3": "Apple",
    "00:23:df": "Apple","3c:22:fb": "Apple","a4:5e:60": "Apple",
    "00:03:93": "Apple","00:11:24": "Apple","00:1f:5b": "Apple",
    "00:0d:93": "Apple","00:19:e3": "Apple","00:1b:63": "Apple",
    "00:22:41": "Apple","00:23:12": "Apple","00:23:32": "Apple",
    "00:23:6c": "Apple","00:24:36": "Apple","00:25:00": "Apple",
    "00:25:4b": "Apple","00:25:bc": "Apple","00:26:08": "Apple",
    "00:26:4a": "Apple","00:26:b0": "Apple","00:26:bb": "Apple",
    "2c:f0:ee": "Brother","00:80:77": "Brother","00:1b:a9": "Brother",
    "00:1f:e1": "Canon","00:00:85": "Canon","00:80:92": "Canon",
    "00:17:c8": "Canon","00:1e:8f": "Samsung","78:52:1a": "Samsung",
    "f8:04:2e": "Xerox","00:00:aa": "Xerox","00:17:a4": "Xerox",
    "00:1d:e5": "Ricoh","00:00:74": "Ricoh","00:60:b0": "HP",
    "64:51:06": "HP",   "ac:16:2d": "HP",   "70:5a:0f": "HP",
}

def mac_vendor(mac: str) -> str:
    prefix = mac.lower()[:8]
    return _OUI_DB.get(prefix, "Unknown")


# ══════════════════════════════════════════════════════
#  SNMP HELPERS  (opcional — pysnmp)
# ══════════════════════════════════════════════════════

try:
    from pysnmp.hlapi import (          # type: ignore
        getCmd, SnmpEngine, CommunityData,
        UdpTransportTarget, ContextData,
        ObjectType, ObjectIdentity,
    )
    HAS_SNMP = True
except ImportError:
    HAS_SNMP = False

SNMP_PRINTER_OIDS = {
    "model":  "1.3.6.1.2.1.25.3.2.1.3.1",   # hrDeviceDescr
    "sysDescr": "1.3.6.1.2.1.1.1.0",          # sysDescr
    "sysName":  "1.3.6.1.2.1.1.5.0",          # sysName
    "pageCount":"1.3.6.1.2.1.43.10.2.1.4.1.1",# prtMarkerLifeCount
    "tonerBk":  "1.3.6.1.2.1.43.11.1.1.9.1.1",# prtMarkerSuppliesLevel black
    "tonerCy":  "1.3.6.1.2.1.43.11.1.1.9.1.2",# cyan
    "tonerMg":  "1.3.6.1.2.1.43.11.1.1.9.1.3",# magenta
    "tonerYe":  "1.3.6.1.2.1.43.11.1.1.9.1.4",# yellow
    "tonerMax": "1.3.6.1.2.1.43.11.1.1.8.1.1",# max toner black
}

def snmp_get_single(ip: str, oid: str,
                    community: str = "public", timeout: float = 1.5) -> Optional[str]:
    if not HAS_SNMP:
        return None
    try:
        it = getCmd(
            SnmpEngine(),
            CommunityData(community, mpModel=1),
            UdpTransportTarget((ip, 161), timeout=timeout, retries=0),
            ContextData(),
            ObjectType(ObjectIdentity(oid))
        )
        errInd, errSt, _, varBinds = next(it)
        if errInd or errSt:
            return None
        for vb in varBinds:
            val = str(vb[1]).strip()
            if val and "No Such" not in val and "noSuch" not in val:
                return val
    except Exception:
        pass
    return None

def snmp_get_printer_info(ip: str) -> Dict:
    info: Dict[str, Optional[str]] = {}
    for key, oid in SNMP_PRINTER_OIDS.items():
        val = snmp_get_single(ip, oid)
        if val:
            info[key] = val
    return info


# ══════════════════════════════════════════════════════
#  mDNS / BONJOUR PRINTER DISCOVERY
# ══════════════════════════════════════════════════════

def mdns_discover_printers(timeout: float = 3.0) -> List[Dict]:
    """
    Envía una consulta mDNS multicast para _ipp._tcp y _pdl-datastream._tcp.
    No requiere dependencias externas.
    """
    found = []
    MDNS_ADDR = "224.0.0.251"
    MDNS_PORT = 5353

    def build_query(service: str) -> bytes:
        # DNS query packet for PTR record
        name_parts = service.split(".")
        name_encoded = b""
        for part in name_parts:
            enc = part.encode()
            name_encoded += bytes([len(enc)]) + enc
        name_encoded += b"\x00"
        return (
            b"\x00\x00"        # Transaction ID
            b"\x00\x00"        # Flags (standard query)
            b"\x00\x01"        # QDCOUNT = 1
            b"\x00\x00"        # ANCOUNT
            b"\x00\x00"        # NSCOUNT
            b"\x00\x00"        # ARCOUNT
            + name_encoded
            + b"\x00\x0c"      # Type PTR
            + b"\x00\x01"      # Class IN
        )

    services = ["_ipp._tcp.local", "_ipps._tcp.local",
                "_pdl-datastream._tcp.local", "_printer._tcp.local"]
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(timeout)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        for svc in services:
            try:
                sock.sendto(build_query(svc), (MDNS_ADDR, MDNS_PORT))
            except Exception:
                pass
        end = time.time() + timeout
        seen_ips: set = set()
        while time.time() < end:
            try:
                data, addr = sock.recvfrom(4096)
                ip = addr[0]
                if ip not in seen_ips and not ip.startswith("127."):
                    seen_ips.add(ip)
                    found.append({
                        "ip":     ip,
                        "source": "mDNS",
                        "name":   _parse_mdns_name(data),
                    })
            except socket.timeout:
                break
            except Exception:
                pass
        sock.close()
    except Exception:
        pass
    return found

def _parse_mdns_name(data: bytes) -> str:
    """Intenta extraer un nombre legible del paquete mDNS."""
    try:
        parts = []
        i = 12  # skip header
        while i < len(data) and data[i] != 0:
            length = data[i]
            part = data[i+1:i+1+length].decode("utf-8", errors="ignore")
            parts.append(part)
            i += 1 + length
        return ".".join(parts) if parts else "mDNS device"
    except Exception:
        return "mDNS device"


# ══════════════════════════════════════════════════════
#  PRINTER SCANNER  (core)
# ══════════════════════════════════════════════════════

PRINTER_PORTS = {
    9100: "RAW/JetDirect",
    515:  "LPD/LPR",
    631:  "IPP",
    80:   "HTTP",
    443:  "HTTPS",
    161:  "SNMP",
}

def _check_port_quick(ip: str, port: int, timeout: float = 0.6) -> bool:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        r = s.connect_ex((ip, port))
        s.close()
        return r == 0
    except Exception:
        return False

def _get_http_title(ip: str, port: int = 80) -> Optional[str]:
    try:
        import urllib.request, ssl
        proto = "https" if port == 443 else "http"
        ctx   = None
        if port == 443:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(
            f"{proto}://{ip}:{port}/",
            headers={"User-Agent": "NetScout/3.0 PrinterDetector"}
        )
        with urllib.request.urlopen(req, timeout=2, context=ctx) as r:
            html = r.read(8192).decode("utf-8", errors="ignore")
            m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
            if m:
                return m.group(1).strip()[:80]
    except Exception:
        pass
    return None

def scan_printer_host(ip: str) -> Optional[Dict]:
    """Escanea un host y determina si es impresora. Devuelve dict o None."""
    open_ports = [p for p in PRINTER_PORTS if _check_port_quick(ip, p)]

    # Debe tener al menos un puerto de impresión real
    if not any(p in open_ports for p in [9100, 515, 631]):
        return None

    hostname = reverse_dns(ip)

    result: Dict = {
        "ip":       ip,
        "hostname": hostname,
        "model":    "Unknown",
        "vendor":   None,
        "ports":    {p: PRINTER_PORTS[p] for p in open_ports},
        "toner":    {},
        "pages":    None,
        "method":   [],
    }

    # ── SNMP ────────────────────────────────────────────────────────────────
    if 161 in open_ports and HAS_SNMP:
        snmp = snmp_get_printer_info(ip)
        if snmp:
            result["method"].append("SNMP")
            model = snmp.get("model") or snmp.get("sysDescr")
            if model:
                result["model"] = model[:70]

            # Contador de páginas
            if snmp.get("pageCount"):
                try:
                    result["pages"] = int(snmp["pageCount"])
                except ValueError:
                    pass

            # Niveles de tóner
            toner_keys = {
                "K": ("tonerBk", "tonerMax"),
                "C": ("tonerCy", None),
                "M": ("tonerMg", None),
                "Y": ("tonerYe", None),
            }
            for color, (lvl_key, max_key) in toner_keys.items():
                lvl = snmp.get(lvl_key)
                if lvl:
                    try:
                        lvl_int = int(lvl)
                        mx_str  = snmp.get(max_key) if max_key else None
                        mx_int  = int(mx_str) if mx_str else None
                        if mx_int and mx_int > 0:
                            pct = int(lvl_int * 100 / mx_int)
                            result["toner"][color] = pct
                        elif lvl_int >= 0:
                            result["toner"][color] = lvl_int
                    except (ValueError, TypeError):
                        pass

    # ── HTTP / HTTPS ─────────────────────────────────────────────────────────
    for port in [80, 443]:
        if port in open_ports:
            title = _get_http_title(ip, port)
            if title:
                result["method"].append("HTTP" if port == 80 else "HTTPS")
                if result["model"] == "Unknown":
                    result["model"] = title
                break

    # Método fallback si ninguno funcionó
    if not result["method"]:
        result["method"].append("Ports")

    return result

def cidr_to_ips(network: str) -> List[str]:
    try:
        net = ipaddress.ip_network(network, strict=False)
        if net.num_addresses > 65536:
            console.print("[red]Network too large (>65536 hosts). Use a smaller CIDR.[/red]")
            sys.exit(1)
        return [str(ip) for ip in net.hosts()]
    except ValueError as e:
        console.print(f"[red]Invalid network: {e}[/red]")
        sys.exit(1)

def format_duration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.2f}s"
    m, s = divmod(int(seconds), 60)
    return f"{m}m {s}s"

# ══════════════════════════════════════════════════════
#  ICMP PING
# ══════════════════════════════════════════════════════

def ping_host(ip: str, timeout: float = 1.0) -> Tuple[bool, float]:
    """Returns (alive, rtt_ms)"""
    start = time.time()
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout*1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(int(timeout)), ip]
    try:
        result = subprocess.run(cmd, capture_output=True, timeout=timeout+1)
        rtt = (time.time() - start) * 1000
        return result.returncode == 0, rtt
    except Exception:
        return False, 0.0

# ══════════════════════════════════════════════════════
#  TCP PORT SCANNER
# ══════════════════════════════════════════════════════

def scan_tcp_port(ip: str, port: int, timeout: float = 1.0) -> Dict:
    result = {"port": port, "state": "closed", "banner": "", "service": None}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        code = sock.connect_ex((ip, port))
        if code == 0:
            result["state"] = "open"
            result["service"] = SERVICE_DB.get(port)
            # Banner grab
            try:
                sock.settimeout(2)
                # Send HTTP probe for web ports
                if port in (80, 8080, 8000, 8888, 3000, 5000):
                    sock.send(b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n")
                else:
                    sock.send(b"\r\n")
                banner = sock.recv(1024).decode("utf-8", errors="replace").strip()
                # Clean banner
                banner = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]', '', banner)
                result["banner"] = banner[:120] if banner else ""
            except Exception:
                pass
        else:
            result["state"] = "closed"
        sock.close()
    except socket.timeout:
        result["state"] = "filtered"
    except Exception:
        result["state"] = "closed"
    return result

# ══════════════════════════════════════════════════════
#  UDP PORT SCANNER (lightweight)
# ══════════════════════════════════════════════════════

UDP_PROBES = {
    53:  b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03",
    123: b"\x1b" + 47 * b"\x00",
    161: b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04\x71\xb4\x01\xe1\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00\x00",
}

def scan_udp_port(ip: str, port: int, timeout: float = 2.0) -> Dict:
    result = {"port": port, "state": "open|filtered", "service": SERVICE_DB.get(port)}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        probe = UDP_PROBES.get(port, b"\x00" * 4)
        sock.sendto(probe, (ip, port))
        try:
            data, _ = sock.recvfrom(1024)
            result["state"] = "open"
        except socket.timeout:
            result["state"] = "open|filtered"
        sock.close()
    except Exception:
        result["state"] = "closed"
    return result

# ══════════════════════════════════════════════════════
#  OS FINGERPRINTING (TTL-based heuristic)
# ══════════════════════════════════════════════════════

def detect_os_ttl(ip: str) -> Tuple[str, int, str]:
    """Returns (os_guess, ttl, confidence)"""
    try:
        system = platform.system().lower()
        if system == "windows":
            cmd = ["ping", "-n", "1", ip]
        else:
            cmd = ["ping", "-c", "1", ip]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
        output = result.stdout + result.stderr
        ttl_match = re.search(r"ttl[=\s]+(\d+)", output, re.IGNORECASE)
        if not ttl_match:
            return "Unknown", 0, "no TTL found"
        ttl = int(ttl_match.group(1))
        # TTL heuristics
        if 0 < ttl <= 64:
            if ttl > 60:
                return "Linux / Unix / macOS / Android", ttl, "high"
            elif ttl > 50:
                return "Linux (some hops)", ttl, "medium"
            else:
                return "Linux / Unix (many hops)", ttl, "low"
        elif 65 <= ttl <= 128:
            if ttl > 120:
                return "Windows (XP/Vista/7/10/11)", ttl, "high"
            else:
                return "Windows (several hops away)", ttl, "medium"
        elif 129 <= ttl <= 255:
            if ttl > 250:
                return "Cisco IOS / Solaris / AIX", ttl, "high"
            else:
                return "Network Device / Appliance", ttl, "medium"
        return "Unknown", ttl, "none"
    except Exception as e:
        return "Unknown", 0, str(e)

# ══════════════════════════════════════════════════════
#  TRACEROUTE
# ══════════════════════════════════════════════════════

def traceroute(target: str, max_hops: int = 30) -> List[Dict]:
    hops = []
    ip = resolve_host(target)
    if not ip:
        return hops
    system = platform.system().lower()
    if system == "windows":
        cmd = ["tracert", "-h", str(max_hops), "-w", "1000", target]
    else:
        cmd = ["traceroute", "-m", str(max_hops), "-w", "1", target]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        for line in result.stdout.splitlines():
            # Parse hop number
            hop_match = re.match(r"\s*(\d+)\s+", line)
            if not hop_match:
                continue
            hop_n = int(hop_match.group(1))
            # Extract IPs
            ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
            # Extract RTTs
            rtts = re.findall(r"(\d+\.?\d*)\s*ms", line)
            host = ips[0] if ips else "*"
            rtt = rtts[0] + " ms" if rtts else "*"
            hostname = reverse_dns(host) if host != "*" else "*"
            hops.append({"hop": hop_n, "ip": host, "hostname": hostname, "rtt": rtt})
    except Exception as e:
        hops.append({"hop": 0, "ip": "error", "hostname": str(e), "rtt": "*"})
    return hops

# ══════════════════════════════════════════════════════
#  NETWORK INTERFACE INFO
# ══════════════════════════════════════════════════════

def get_network_interfaces() -> List[Dict]:
    interfaces = []
    try:
        if platform.system().lower() == "windows":
            cmd = ["ipconfig", "/all"]
        else:
            cmd = ["ip", "addr", "show"]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        # Simple parse for Linux
        current_iface = None
        for line in result.stdout.splitlines():
            iface_match = re.match(r"^\d+:\s+(\S+):", line)
            if iface_match:
                current_iface = {"name": iface_match.group(1), "ips": [], "mac": ""}
                interfaces.append(current_iface)
            ip_match = re.search(r"inet\s+([\d.]+/\d+)", line)
            if ip_match and current_iface:
                current_iface["ips"].append(ip_match.group(1))
            mac_match = re.search(r"link/ether\s+([\da-f:]+)", line)
            if mac_match and current_iface:
                current_iface["mac"] = mac_match.group(1)
    except Exception as e:
        interfaces.append({"name": "error", "ips": [], "mac": str(e)})
    return [i for i in interfaces if i.get("ips") or i.get("mac")]

# ══════════════════════════════════════════════════════
#  ARP SCAN
# ══════════════════════════════════════════════════════

def arp_scan(network: str) -> List[Dict]:
    """ARP scan using system arp-scan or arp -a"""
    results = []
    # Try arp-scan first
    try:
        result = subprocess.run(
            ["arp-scan", "--localnet", "-q"],
            capture_output=True, text=True, timeout=30
        )
        for line in result.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) >= 2:
                ip = parts[0].strip()
                mac = parts[1].strip()
                vendor = parts[2].strip() if len(parts) > 2 else "Unknown"
                if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
                    results.append({"ip": ip, "mac": mac, "vendor": vendor})
        if results:
            return results
    except FileNotFoundError:
        pass
    # Fallback: arp -a
    try:
        result = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=10)
        for line in result.stdout.splitlines():
            ip_match = re.search(r"\(?([\d.]+)\)?", line)
            mac_match = re.search(r"([\da-fA-F]{1,2}[:\-]){5}[\da-fA-F]{1,2}", line)
            if ip_match and mac_match:
                results.append({
                    "ip": ip_match.group(1),
                    "mac": mac_match.group(0),
                    "vendor": "ARP Cache"
                })
    except Exception:
        pass
    return results

# ══════════════════════════════════════════════════════
#  DNS ENUMERATION
# ══════════════════════════════════════════════════════

COMMON_SUBDOMAINS = [
    "www","mail","ftp","smtp","pop","imap","vpn","ssh","dev","test",
    "staging","api","admin","portal","blog","shop","cdn","static","ns1","ns2",
    "mx","remote","webmail","secure","docs","support","help","status","git",
]

def dns_enum(domain: str) -> Dict:
    results = {"A": [], "MX": [], "NS": [], "TXT": [], "subdomains": []}
    # A record
    try:
        ans = socket.getaddrinfo(domain, None)
        results["A"] = list(set(r[4][0] for r in ans))
    except Exception:
        pass
    # Try dig/nslookup for more records
    for rtype in ("MX", "NS", "TXT"):
        try:
            r = subprocess.run(
                ["dig", "+short", domain, rtype],
                capture_output=True, text=True, timeout=5
            )
            results[rtype] = [l.strip() for l in r.stdout.splitlines() if l.strip()]
        except Exception:
            pass
    # Subdomain bruteforce
    def check_sub(sub):
        try:
            ip = socket.gethostbyname(f"{sub}.{domain}")
            return {"sub": sub, "fqdn": f"{sub}.{domain}", "ip": ip}
        except Exception:
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        futures = {ex.submit(check_sub, s): s for s in COMMON_SUBDOMAINS}
        for f in concurrent.futures.as_completed(futures):
            r = f.result()
            if r:
                results["subdomains"].append(r)
    return results

# ══════════════════════════════════════════════════════
#  VULNERABILITY HINTS
# ══════════════════════════════════════════════════════

VULN_HINTS = {
    21:    "FTP may allow anonymous login or use weak credentials",
    23:    "Telnet transmits credentials in plaintext — replace with SSH",
    69:    "TFTP has no authentication — file exfiltration risk",
    135:   "MS-RPC exposure — historic attack vector (Blaster worm etc.)",
    139:   "NetBIOS — information leakage and relay attacks",
    445:   "SMB — EternalBlue (MS17-010), WannaCry target port",
    1433:  "MSSQL direct exposure — credential brute-force risk",
    2375:  "Docker API WITHOUT TLS — full container takeover possible",
    3306:  "MySQL direct exposure — brute-force / SQLi risk",
    3389:  "RDP — BlueKeep (CVE-2019-0708), brute-force attacks",
    4444:  "Metasploit default port — active C2 listener?",
    5900:  "VNC — often weak/no authentication",
    6379:  "Redis with no auth — arbitrary command execution",
    8888:  "Jupyter Notebook — often unauthenticated RCE",
    9200:  "Elasticsearch — often unauthenticated data exposure",
    27017: "MongoDB — often unauthenticated, full DB access",
}

def get_vuln_hints(open_ports: List[int]) -> List[Tuple[int, str]]:
    return [(p, VULN_HINTS[p]) for p in open_ports if p in VULN_HINTS]

# ══════════════════════════════════════════════════════
#  DISPLAY HELPERS
# ══════════════════════════════════════════════════════

def print_banner():
    console.print(BANNER)
    console.print(Rule(style="cyan"))

def make_port_table(scan_results: List[Dict], title: str = "Port Scan Results") -> Table:
    table = Table(
        title=title,
        box=box.ROUNDED,
        border_style="cyan",
        header_style="bold cyan",
        show_lines=True,
        padding=(0,1),
    )
    table.add_column("Port", style="bold white", justify="right", width=7)
    table.add_column("Proto", width=6)
    table.add_column("State", width=10)
    table.add_column("Service", width=14)
    table.add_column("Risk", width=12)
    table.add_column("Description", width=30)
    table.add_column("Banner", overflow="fold", max_width=50)

    for r in scan_results:
        if r["state"] != "open":
            continue
        svc = r.get("service") or {}
        risk = svc.get("risk", "unknown")
        risk_col = RISK_COLORS.get(risk, "white")
        table.add_row(
            f"[bold]{r['port']}[/bold]",
            r.get("proto", "tcp").upper(),
            f"[bold green]● OPEN[/bold green]",
            f"[cyan]{svc.get('name','?')}[/cyan]",
            f"[{risk_col}]{risk.upper()}[/{risk_col}]",
            svc.get("desc", "Unknown"),
            f"[dim]{escape(r.get('banner','')[:80])}[/dim]",
        )
    return table

# ══════════════════════════════════════════════════════
#  MAIN SCAN ENGINE
# ══════════════════════════════════════════════════════

def run_full_scan(target: str, ports: List[int], threads: int, timeout: float,
                   udp: bool = False, os_detect: bool = True, banner: bool = True):
    console.print(f"\n[bold cyan]┌─[Target Resolution]─────────────────────────────[/bold cyan]")
    ip = resolve_host(target)
    if not ip:
        console.print(f"[red]✗ Cannot resolve '{target}'[/red]")
        return
    hostname = reverse_dns(ip) if ip != target else target
    console.print(f"[bold cyan]│[/bold cyan] Host     : [bold white]{target}[/bold white]")
    console.print(f"[bold cyan]│[/bold cyan] IP       : [bold yellow]{ip}[/bold yellow]")
    console.print(f"[bold cyan]│[/bold cyan] rDNS     : [dim]{hostname}[/dim]")
    console.print(f"[bold cyan]│[/bold cyan] Ports    : [white]{len(ports)} to scan[/white]")
    console.print(f"[bold cyan]│[/bold cyan] Threads  : [white]{threads}[/white]")
    console.print(f"[bold cyan]│[/bold cyan] Timeout  : [white]{timeout}s[/white]")
    console.print(f"[bold cyan]└─────────────────────────────────────────────────[/bold cyan]\n")

    start_time = time.time()

    # ── PING ──────────────────────────────────────────
    console.print("[bold]◉ Host Discovery[/bold]")
    alive, rtt = ping_host(ip)
    if alive:
        console.print(f"  [green]✔ Host is UP[/green]  [dim](RTT: {rtt:.1f} ms)[/dim]")
    else:
        console.print(f"  [yellow]⚠ ICMP blocked or host unreachable[/yellow]  [dim](proceeding anyway)[/dim]")

    # ── OS DETECT ─────────────────────────────────────
    if os_detect:
        console.print("\n[bold]◉ OS Fingerprint (TTL-based)[/bold]")
        os_guess, ttl, confidence = detect_os_ttl(ip)
        console.print(f"  OS Guess   : [cyan]{os_guess}[/cyan]")
        console.print(f"  TTL        : [yellow]{ttl}[/yellow]")
        console.print(f"  Confidence : [dim]{confidence}[/dim]")

    # ── TCP SCAN ──────────────────────────────────────
    console.print(f"\n[bold]◉ TCP Port Scan ({len(ports)} ports)[/bold]")
    tcp_results = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=40),
        TextColumn("[bold cyan]{task.completed}/{task.total}[/bold cyan]"),
        TimeElapsedColumn(),
        console=console,
    ) as prog:
        task = prog.add_task("  Scanning TCP ports...", total=len(ports))
        open_count = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
            futures = {ex.submit(scan_tcp_port, ip, p, timeout): p for p in ports}
            for f in concurrent.futures.as_completed(futures):
                r = f.result()
                r["proto"] = "tcp"
                tcp_results.append(r)
                if r["state"] == "open":
                    open_count += 1
                prog.advance(task)

    tcp_open = [r for r in tcp_results if r["state"] == "open"]
    tcp_filtered = [r for r in tcp_results if r["state"] == "filtered"]
    console.print(f"  [green]Open:[/green] {len(tcp_open)}  [yellow]Filtered:[/yellow] {len(tcp_filtered)}  [dim]Closed: {len(ports)-len(tcp_open)-len(tcp_filtered)}[/dim]")

    if tcp_open:
        tcp_open.sort(key=lambda x: x["port"])
        console.print()
        console.print(make_port_table(tcp_open, f"[bold cyan]TCP Open Ports on {ip}[/bold cyan]"))

    # ── UDP SCAN ──────────────────────────────────────
    udp_results = []
    if udp:
        udp_ports = [53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514]
        console.print(f"\n[bold]◉ UDP Port Scan ({len(udp_ports)} ports)[/bold]")
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                      BarColumn(bar_width=40), TextColumn("{task.completed}/{task.total}"),
                      console=console) as prog:
            task = prog.add_task("  Scanning UDP...", total=len(udp_ports))
            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
                futures = {ex.submit(scan_udp_port, ip, p, timeout): p for p in udp_ports}
                for f in concurrent.futures.as_completed(futures):
                    r = f.result()
                    r["proto"] = "udp"
                    udp_results.append(r)
                    prog.advance(task)
        udp_open = [r for r in udp_results if "open" in r["state"]]
        if udp_open:
            udp_open.sort(key=lambda x: x["port"])
            console.print()
            t = Table(title="UDP Open/Filtered Ports", box=box.ROUNDED, border_style="cyan", header_style="bold cyan")
            t.add_column("Port", width=7, justify="right")
            t.add_column("State", width=14)
            t.add_column("Service", width=14)
            t.add_column("Description", width=35)
            for r in udp_open:
                svc = r.get("service") or {}
                t.add_row(
                    str(r["port"]),
                    f"[yellow]{r['state']}[/yellow]",
                    f"[cyan]{svc.get('name','?')}[/cyan]",
                    svc.get("desc","Unknown")
                )
            console.print(t)

    # ── VULNERABILITY HINTS ───────────────────────────
    all_open_ports = [r["port"] for r in tcp_open] + [r["port"] for r in udp_results if "open" in r.get("state","")]
    hints = get_vuln_hints(all_open_ports)
    if hints:
        console.print()
        console.print(Panel(
            "\n".join(f"  [bold red]⚠[/bold red] [yellow]Port {p}[/yellow] — {h}" for p, h in hints),
            title="[bold red]⚠ Security Hints[/bold red]",
            border_style="red",
        ))

    elapsed = time.time() - start_time
    console.print(f"\n[dim]Scan completed in {format_duration(elapsed)}  •  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}[/dim]")
    console.print(Rule(style="cyan"))


def run_discovery(network: str = "", threads: int = 60, timeout: float = 1.0):
    """Host discovery sweep. Si no se pasa network, auto-detecta."""
    if not network:
        console.print("\n[bold cyan]◉ Ping Sweep — Auto-detecting network...[/bold cyan]")
        network = prompt_network_selection("Ping Sweep")
        if not network:
            return

    # Si elige "ALL" → sweepear todas las redes
    if network == "ALL":
        nets = get_all_networks()
        for n in nets:
            run_discovery(n["network"], threads, timeout)
        return

    ips = cidr_to_ips(network)
    console.print(f"\n[bold cyan]◉ Ping Sweep — {network}[/bold cyan]  [dim]({len(ips)} hosts)[/dim]\n")
    alive_hosts: List[Dict] = []

    with Progress(SpinnerColumn(), TextColumn("{task.description}"),
                  BarColumn(bar_width=40), TextColumn("{task.completed}/{task.total}"),
                  TimeElapsedColumn(), console=console) as prog:
        task = prog.add_task("  Sweeping...", total=len(ips))
        lock = threading.Lock()

        def check(ip):
            alive, rtt = ping_host(ip, timeout)
            if alive:
                hostname = reverse_dns(ip)
                with lock:
                    alive_hosts.append({"ip": ip, "rtt": rtt, "hostname": hostname})
            prog.advance(task)

        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
            list(ex.map(check, ips))

    alive_hosts.sort(key=lambda x: list(map(int, x["ip"].split("."))))
    table = Table(title=f"Live Hosts in {network}", box=box.ROUNDED, border_style="green",
                  header_style="bold green")
    table.add_column("IP Address", style="bold white")
    table.add_column("Hostname")
    table.add_column("RTT")
    for h in alive_hosts:
        table.add_row(h["ip"], h["hostname"], f"{h['rtt']:.1f} ms")
    console.print(table)
    console.print(f"\n[green]Found {len(alive_hosts)} live host(s) out of {len(ips)}[/green]")


def run_traceroute(target: str):
    console.print(f"\n[bold cyan]◉ Traceroute to {target}[/bold cyan]\n")
    hops = traceroute(target)
    table = Table(title=f"Route to {target}", box=box.ROUNDED, border_style="cyan",
                  header_style="bold cyan")
    table.add_column("Hop", justify="right", width=5)
    table.add_column("IP Address", width=18)
    table.add_column("Hostname", width=40)
    table.add_column("RTT", width=12)
    for h in hops:
        ip_col = f"[yellow]{h['ip']}[/yellow]" if h["ip"] != "*" else "[dim]*[/dim]"
        table.add_row(str(h["hop"]), ip_col, h["hostname"], h["rtt"])
    console.print(table)


def run_dns_enum(domain: str):
    console.print(f"\n[bold cyan]◉ DNS Enumeration — {domain}[/bold cyan]\n")
    with Progress(SpinnerColumn(), TextColumn("  Enumerating DNS records..."), console=console) as p:
        p.add_task("")
        results = dns_enum(domain)

    # A records
    if results["A"]:
        console.print(f"[bold]A Records:[/bold]  " + "  ".join(f"[yellow]{ip}[/yellow]" for ip in results["A"]))
    for rtype in ("MX", "NS", "TXT"):
        if results[rtype]:
            console.print(f"\n[bold]{rtype} Records:[/bold]")
            for r in results[rtype]:
                console.print(f"  [cyan]{r}[/cyan]")

    if results["subdomains"]:
        table = Table(title="Discovered Subdomains", box=box.ROUNDED, border_style="cyan",
                      header_style="bold cyan")
        table.add_column("Subdomain", width=20)
        table.add_column("FQDN", width=40)
        table.add_column("IP", width=18)
        for s in sorted(results["subdomains"], key=lambda x: x["sub"]):
            table.add_row(s["sub"], s["fqdn"], s["ip"])
        console.print()
        console.print(table)
    console.print(f"\n[dim]{len(results['subdomains'])} subdomains found[/dim]")


def run_arp_scan(network: str = ""):
    if not network:
        console.print("\n[bold cyan]◉ ARP Scan — Auto-detecting network...[/bold cyan]")
        network = prompt_network_selection("ARP Scan") or ""

    console.print(f"\n[bold cyan]◉ ARP Scan[/bold cyan]  [dim](network: {network or 'local cache'})[/dim]\n")
    results = arp_scan(network)
    if not results:
        console.print("[yellow]No ARP results. Try running as root or install arp-scan.[/yellow]")
        return
    # Enrich with vendor
    for r in results:
        if r.get("vendor") in (None, "Unknown", "ARP Cache", ""):
            r["vendor"] = mac_vendor(r.get("mac", ""))
    table = Table(title="ARP Scan Results", box=box.ROUNDED, border_style="green",
                  header_style="bold green")
    table.add_column("IP Address",  style="bold white")
    table.add_column("MAC Address", style="cyan")
    table.add_column("Vendor / Source")
    for r in results:
        table.add_row(r["ip"], r["mac"], r["vendor"])
    console.print(table)


def run_interfaces():
    console.print(f"\n[bold cyan]◉ Local Network Interfaces[/bold cyan]\n")
    ifaces = get_network_interfaces()
    table = Table(title="Network Interfaces", box=box.ROUNDED, border_style="cyan",
                  header_style="bold cyan")
    table.add_column("Interface", style="bold white")
    table.add_column("IP / CIDR",  style="yellow")
    table.add_column("MAC Address", style="cyan")
    for i in ifaces:
        table.add_row(
            i["name"],
            "\n".join(i["ips"]) or "—",
            i["mac"] or "—",
        )
    console.print(table)

    # Auto-detected scannable networks
    nets = get_all_networks()
    if nets:
        console.print()
        t2 = Table(title="Auto-Detected Scannable Networks", box=box.SIMPLE_HEAVY,
                   border_style="green", header_style="bold green")
        t2.add_column("Interface", style="bold white", width=18)
        t2.add_column("IP local",  style="yellow",     width=18)
        t2.add_column("Red CIDR",  style="cyan",       width=20)
        t2.add_column("Hosts",     justify="right",    width=8)
        for n in nets:
            try:
                nh = ipaddress.ip_network(n["network"], strict=False).num_addresses - 2
            except Exception:
                nh = 0
            t2.add_row(n["interface"], n["ip"], n["network"], str(nh))
        console.print(t2)
    console.print(f"\n[dim]Local IP: {get_local_ip()}[/dim]")


# ══════════════════════════════════════════════════════
#  PRINTER SCAN  (run function)
# ══════════════════════════════════════════════════════

def run_printer_scan(network: str = "", threads: int = 80, timeout: float = 0.7):
    """Escanea la red en busca de impresoras, con auto-detección de red."""
    console.print()
    console.print(Panel(
        f"[bold cyan]🖨  Printer Scanner[/bold cyan]\n"
        f"[dim]Detecta impresoras via puertos 9100/515/631, SNMP y HTTP.\n"
        f"SNMP disponible: {'[green]✔ Sí[/green]' if HAS_SNMP else '[yellow]✘ No[/yellow] (pip install pysnmp)'}[/dim]",
        border_style="cyan",
    ))

    if not network:
        network = prompt_network_selection("Printer Scan")
        if not network:
            return

    # Soporte multi-red
    if network == "ALL":
        nets = get_all_networks()
        all_printers: List[Dict] = []
        for n in nets:
            found = _printer_scan_network(n["network"], threads, timeout)
            all_printers.extend(found)
        _display_printer_results(all_printers, "All Networks")
        _offer_export(all_printers, "printers")
        return

    printers = _printer_scan_network(network, threads, timeout)
    _display_printer_results(printers, network)
    _offer_export(printers, "printers")


def _printer_scan_network(network: str, threads: int, timeout: float) -> List[Dict]:
    ips = cidr_to_ips(network)
    console.print(f"\n  [bold]▶ Escaneando {network} ({len(ips)} hosts)...[/bold]\n")

    # mDNS discovery (rápido, en paralelo al TCP scan)
    mdns_hits: Dict[str, str] = {}
    import threading as _th
    mdns_result: List[Dict] = []
    def _run_mdns():
        for hit in mdns_discover_printers(timeout=3.0):
            mdns_hits[hit["ip"]] = hit.get("name","mDNS")
    mdns_thread = _th.Thread(target=_run_mdns, daemon=True)
    mdns_thread.start()

    printers: List[Dict] = []
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=40),
        TextColumn("[bold cyan]{task.completed}/{task.total}[/bold cyan]"),
        TimeElapsedColumn(),
        console=console,
    ) as prog:
        task = prog.add_task("  🔍 Detectando impresoras...", total=len(ips))
        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
            futures = {ex.submit(scan_printer_host, ip): ip for ip in ips}
            for fut in concurrent.futures.as_completed(futures):
                res = fut.result()
                if res:
                    printers.append(res)
                prog.advance(task)

    mdns_thread.join(timeout=4)

    # Fusionar resultados mDNS con el escaneo TCP
    printer_ips = {p["ip"] for p in printers}
    for mip, mname in mdns_hits.items():
        if mip not in printer_ips:
            printers.append({
                "ip":       mip,
                "hostname": reverse_dns(mip),
                "model":    mname,
                "vendor":   None,
                "ports":    {},
                "toner":    {},
                "pages":    None,
                "method":   ["mDNS"],
            })
        else:
            # Enriquecer con nombre mDNS si el modelo sigue desconocido
            for p in printers:
                if p["ip"] == mip and p["model"] == "Unknown":
                    p["model"] = mname
                    p["method"].append("mDNS")

    printers.sort(key=lambda x: list(map(int, x["ip"].split("."))))
    return printers


def _toner_bar(pct: int) -> str:
    """Barra de tóner coloreada."""
    filled = int(pct / 10)
    bar    = "█" * filled + "░" * (10 - filled)
    if pct > 50:
        color = "green"
    elif pct > 20:
        color = "yellow"
    else:
        color = "bold red"
    return f"[{color}]{bar}[/{color}] {pct}%"


def _display_printer_results(printers: List[Dict], label: str):
    console.print()
    if not printers:
        console.print(Panel(
            f"[yellow]No se encontraron impresoras en {label}[/yellow]\n"
            "[dim]Asegúrate de tener acceso a la red y permisos adecuados.[/dim]",
            border_style="yellow",
        ))
        return

    table = Table(
        title=f"🖨  Impresoras detectadas — {label}",
        box=box.ROUNDED, border_style="cyan",
        header_style="bold cyan", show_lines=True, padding=(0,1),
    )
    table.add_column("IP",        style="bold white",  width=16)
    table.add_column("Hostname",  style="dim",         width=22, overflow="fold")
    table.add_column("Modelo",    style="bold yellow",  width=30, overflow="fold")
    table.add_column("Puertos",   width=20)
    table.add_column("Tóner",     width=28)
    table.add_column("Páginas",   justify="right", width=9)
    table.add_column("Método",    style="dim", width=16)

    for p in printers:
        ports_str = ", ".join(
            f"[cyan]{port}[/cyan]" for port in p["ports"]
        ) if p["ports"] else "[dim]mDNS[/dim]"

        toner_str = ""
        if p["toner"]:
            parts = []
            for color, pct in p["toner"].items():
                try:
                    parts.append(f"{color}:{_toner_bar(int(pct))}")
                except Exception:
                    parts.append(f"{color}:{pct}")
            toner_str = "\n".join(parts)
        else:
            toner_str = "[dim]N/A[/dim]"

        pages_str = f"[dim]{p['pages']:,}[/dim]" if p.get("pages") else "[dim]—[/dim]"

        table.add_row(
            p["ip"],
            p.get("hostname") or "—",
            p["model"],
            ports_str,
            toner_str,
            pages_str,
            ", ".join(p["method"]),
        )

    console.print(table)
    console.print(
        f"\n[bold green]✔ {len(printers)} impresora(s) encontrada(s)[/bold green]"
    )


# ══════════════════════════════════════════════════════
#  AUTO MULTI-NETWORK SWEEP
# ══════════════════════════════════════════════════════

def run_auto_sweep(threads: int = 60, timeout: float = 1.0):
    """Escanea TODAS las redes detectadas automáticamente en paralelo."""
    nets = get_all_networks()
    if not nets:
        console.print("[red]No se detectaron redes locales.[/red]")
        return

    console.print()
    console.print(Panel(
        f"[bold cyan]⚡ Auto Multi-Network Sweep[/bold cyan]\n"
        + "\n".join(
            f"  [yellow]{n['network']}[/yellow]  "
            f"[dim](iface: {n['interface']}, ip: {n['ip']})[/dim]"
            for n in nets
        ),
        border_style="cyan",
    ))

    for n in nets:
        run_discovery(n["network"], threads, timeout)


# ══════════════════════════════════════════════════════
#  EXPORT RESULTS
# ══════════════════════════════════════════════════════

def _offer_export(data: List[Dict], label: str = "results"):
    """Ofrece exportar resultados a JSON."""
    try:
        choice = console.input(
            "\n  [bold]¿Exportar resultados a JSON? [s/N]:[/bold] "
        ).strip().lower()
        if choice == "s":
            import json
            fname = f"netscout_{label}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            with open(fname, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False, default=str)
            console.print(f"  [green]✔ Guardado: {fname}[/green]")
    except (KeyboardInterrupt, EOFError):
        pass


# ══════════════════════════════════════════════════════
#  INTERACTIVE MENU
# ══════════════════════════════════════════════════════

def interactive_menu():
    print_banner()

    # Mostrar redes detectadas al arrancar
    nets = get_all_networks()
    if nets:
        net_lines = "  ".join(
            f"[yellow]{n['network']}[/yellow][dim]({n['interface']})[/dim]"
            for n in nets
        )
        console.print(
            Panel(f"[bold]🌐 Redes detectadas:[/bold]  {net_lines}",
                  border_style="dim cyan", padding=(0,2))
        )

    while True:
        console.print()
        console.print(Panel(
            "\n".join([
                "[bold]  1.[/bold]  [cyan]Full Scan[/cyan]          — TCP port scan + OS detect + banners",
                "[bold]  2.[/bold]  [cyan]Quick Scan[/cyan]         — Top 20 ports fast",
                "[bold]  3.[/bold]  [cyan]Custom Port Scan[/cyan]   — Define port range",
                "[bold]  4.[/bold]  [cyan]Ping Sweep[/cyan]         — Host discovery [bold green](auto-red)[/bold green]",
                "[bold]  5.[/bold]  [cyan]ARP Scan[/cyan]           — Layer-2 scan / local cache [bold green](auto-red)[/bold green]",
                "[bold]  6.[/bold]  [cyan]Traceroute[/cyan]         — Route path to target",
                "[bold]  7.[/bold]  [cyan]DNS Enumeration[/cyan]    — Records + subdomain bruteforce",
                "[bold]  8.[/bold]  [cyan]Interface Info[/cyan]     — Local network interfaces + redes",
                "[bold]  9.[/bold]  [cyan]Vulnerability Scan[/cyan] — Full TCP + deep vuln hints",
                "[bold] 10.[/bold]  [cyan]UDP Scan[/cyan]           — Common UDP ports",
                "[bold] 11.[/bold]  [bold magenta]🖨  Printer Scan[/bold magenta]      — Detecta impresoras (SNMP+mDNS) [bold green](auto-red)[/bold green]",
                "[bold] 12.[/bold]  [bold yellow]⚡ Auto Sweep[/bold yellow]        — Escanea TODAS las redes detectadas",
                "[bold]  q.[/bold]  [red]Quit[/red]",
            ]),
            title="[bold cyan]NetScout v3.0 — Main Menu[/bold cyan]",
            border_style="cyan",
        ))

        choice = console.input("\n[bold cyan]netscout>[/bold cyan] ").strip().lower()

        if choice == "q":
            console.print("\n[dim]Bye! Stay ethical.[/dim]\n")
            break

        elif choice == "8":
            run_interfaces()

        elif choice == "11":
            threads = int(console.input(
                "  [bold]Threads [default 80]:[/bold] ").strip() or "80")
            timeout = float(console.input(
                "  [bold]Timeout [default 0.7]:[/bold] ").strip() or "0.7")
            run_printer_scan(threads=threads, timeout=timeout)

        elif choice == "12":
            threads = int(console.input(
                "  [bold]Threads [default 60]:[/bold] ").strip() or "60")
            timeout = float(console.input(
                "  [bold]Timeout [default 1]:[/bold] ").strip() or "1")
            run_auto_sweep(threads, timeout)

        elif choice in ("1","2","3","4","5","6","7","9","10"):
            if choice == "4":
                threads = int(console.input(
                    "  [bold]Threads [default 60]:[/bold] ").strip() or "60")
                timeout = float(console.input(
                    "  [bold]Timeout [default 1]:[/bold] ").strip() or "1")
                run_discovery("", threads, timeout)   # ← auto-detect
            elif choice == "5":
                run_arp_scan()                         # ← auto-detect
            elif choice == "6":
                target = console.input("  [bold]Target (host/IP):[/bold] ").strip()
                run_traceroute(target)
            elif choice == "7":
                domain = console.input("  [bold]Domain (e.g. example.com):[/bold] ").strip()
                run_dns_enum(domain)
            else:
                target = console.input("  [bold]Target (host/IP):[/bold] ").strip()
                threads = int(console.input(
                    "  [bold]Threads [default 100]:[/bold] ").strip() or "100")
                timeout = float(console.input(
                    "  [bold]Timeout [default 1]:[/bold] ").strip() or "1")

                if choice == "2":
                    ports = [21,22,23,25,53,80,110,139,143,443,445,3306,
                             3389,5900,8080,8443,27017,6379,9200,2375]
                elif choice == "3":
                    pr = console.input(
                        "  [bold]Port range (e.g. 1-1024 or 22,80,443):[/bold] ").strip()
                    if "-" in pr:
                        lo, hi = pr.split("-")
                        ports = list(range(int(lo), int(hi)+1))
                    else:
                        ports = [int(p.strip()) for p in pr.split(",")]
                elif choice == "10":
                    ports = TOP_100_PORTS
                else:
                    ports = TOP_100_PORTS

                run_full_scan(
                    target=target,
                    ports=ports,
                    threads=threads,
                    timeout=timeout,
                    udp=(choice == "10"),
                    os_detect=True,
                    banner=True,
                )


# ══════════════════════════════════════════════════════
#  CLI ARGUMENT PARSING
# ══════════════════════════════════════════════════════

def build_parser():
    p = argparse.ArgumentParser(
        prog="netscout",
        description="NetScout — Professional Network Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  netscout                           # Interactive menu (auto-detects networks)
  netscout scan 192.168.1.1          # Full scan
  netscout scan example.com -p 1-1024 -t 200
  netscout sweep                     # Ping sweep (auto-detects network)
  netscout sweep 192.168.1.0/24      # Ping sweep on specific CIDR
  netscout printers                  # Find printers (auto-detects network)
  netscout printers 10.0.0.0/24      # Find printers on specific CIDR
  netscout autosweep                 # Sweep ALL local networks at once
  netscout traceroute 8.8.8.8
  netscout dns example.com
  netscout arp
  netscout ifaces
        """
    )
    p.add_argument("--version", action="version", version=f"NetScout {VERSION}")
    sub = p.add_subparsers(dest="command")

    # scan
    sc = sub.add_parser("scan", help="TCP/UDP port scan")
    sc.add_argument("target", help="IP or hostname")
    sc.add_argument("-p","--ports", default="top100", help="Ports: top100 | 1-1024 | 22,80,443")
    sc.add_argument("-t","--threads", type=int, default=100)
    sc.add_argument("--timeout", type=float, default=1.0)
    sc.add_argument("-u","--udp", action="store_true", help="Include UDP scan")
    sc.add_argument("--no-os", action="store_true", help="Skip OS detection")

    # printers
    pr = sub.add_parser("printers", help="Scan for printers (auto-detects network)")
    pr.add_argument("network", nargs="?", default="",
                    help="CIDR (opcional, se auto-detecta si no se indica)")
    pr.add_argument("-t","--threads", type=int, default=80)
    pr.add_argument("--timeout",      type=float, default=0.7)

    # autosweep
    asw = sub.add_parser("autosweep", help="Sweep all auto-detected local networks")
    asw.add_argument("-t","--threads", type=int,   default=60)
    asw.add_argument("--timeout",      type=float, default=1.0)

    # sweep  (keep existing but make network optional)
    sw = sub.add_parser("sweep", help="Ping sweep / host discovery (auto-detects network)")
    sw.add_argument("network", nargs="?", default="",
                    help="CIDR (opcional)")
    sw.add_argument("-t","--threads", type=int, default=60)
    sw.add_argument("--timeout", type=float, default=1.0)

    # traceroute
    tr = sub.add_parser("traceroute", help="Traceroute to target")
    tr.add_argument("target")

    # dns
    dn = sub.add_parser("dns", help="DNS enumeration + subdomain brute")
    dn.add_argument("domain")

    # arp
    ar = sub.add_parser("arp", help="ARP scan / cache dump")
    ar.add_argument("network", nargs="?", default="")

    # ifaces
    sub.add_parser("ifaces", help="Show local network interfaces")

    return p


def parse_ports(spec: str) -> List[int]:
    if spec == "top100":
        return TOP_100_PORTS
    if "-" in spec and "," not in spec:
        lo, hi = spec.split("-")
        return list(range(int(lo), int(hi)+1))
    return [int(p.strip()) for p in spec.split(",")]


def main():
    parser = build_parser()
    if len(sys.argv) == 1:
        interactive_menu()
        return

    args = parser.parse_args()

    if not args.command:
        interactive_menu()
        return

    print_banner()

    if args.command == "scan":
        ports = parse_ports(args.ports)
        run_full_scan(
            target=args.target,
            ports=ports,
            threads=args.threads,
            timeout=args.timeout,
            udp=args.udp,
            os_detect=not args.no_os,
        )
    elif args.command == "sweep":
        run_discovery(getattr(args, "network", ""), args.threads, args.timeout)
    elif args.command == "traceroute":
        run_traceroute(args.target)
    elif args.command == "dns":
        run_dns_enum(args.domain)
    elif args.command == "arp":
        run_arp_scan(getattr(args, "network", ""))
    elif args.command == "ifaces":
        run_interfaces()
    elif args.command == "printers":
        run_printer_scan(
            network=getattr(args, "network", ""),
            threads=args.threads,
            timeout=args.timeout,
        )
    elif args.command == "autosweep":
        run_auto_sweep(args.threads, args.timeout)


if __name__ == "__main__":
    main()