#!/usr/bin/env python3
"""NetScope: TCP port and service discovery with rule-based risk rating.

Scan only machines you own or have written permission to test.
"""
import argparse
import csv
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

REPORTS = Path(__file__).parent / "reports"
# Windows retries a refused connect for about 2 s, so a 1 s timeout would report closed ports as filtered.
TIMEOUT = 3.0 if os.name == "nt" else 0.5
BANNER_TIMEOUT = 1.5
MAX_THREADS = 500
DEFAULT_PORTS = "1-1024,1433,3306,3389,5432,5900,6379,8000,8080,8443,27017"
FIELDS = ["port", "service", "detected_by", "banner", "risk", "reason", "fix", "nmap"]

PORT_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
    135: "msrpc", 139: "netbios", 143: "imap", 443: "https", 445: "smb", 465: "smtps",
    993: "imaps", 995: "pop3s", 1433: "mssql", 3306: "mysql", 3389: "rdp",
    5432: "postgresql", 5900: "vnc", 6379: "redis", 8000: "http", 8080: "http",
    8443: "https", 9100: "printer", 27017: "mongodb",
}

# What a service says about itself beats a guess from its port number. Order matters.
SIGNATURES = [
    (r"^SSH-", "ssh"),
    (r"^HTTP/\S+ 400\b.*HTTPS", "https"),
    (r"^HTTP/\d", "http"),
    (r"^220[ -].*FTP", "ftp"),
    (r"^220[ -].*(SMTP|Postfix)", "smtp"),
    (r"^\+OK", "pop3"),
    (r"^\* OK", "imap"),
    (r"^RFB \d", "vnc"),
    (r"mysql_native_password|caching_sha2_password|MariaDB", "mysql"),
    (r"^-(ERR|NOAUTH|DENIED)", "redis"),
    (r"^\xff[\xfb-\xfe]", "telnet"),
]

_DB = ("High", "Database is reachable over the network", "Bind it to localhost or restrict it with a firewall")
_MAIL = ("Medium", "Passwords may travel as plain text", "Use the TLS version (POP3S/IMAPS)")
_TLS = ("Low", "Encrypted service", "Keep the server and TLS settings updated")
RULES = {
    "telnet": ("High", "Login and data travel as plain text", "Disable Telnet and use SSH"),
    "ftp": ("High", "Password travels as plain text", "Use SFTP or FTPS"),
    "smb": ("High", "File sharing is a common ransomware target", "Block it from untrusted networks, disable SMBv1, patch"),
    "netbios": ("High", "Leaks machine and share names", "Disable NetBIOS over TCP/IP if unused"),
    "rdp": ("High", "Remote desktop is a common password-guessing target", "Allow only through a VPN, use strong passwords"),
    "vnc": ("High", "Remote screen access, often weakly protected", "Allow only through a VPN or SSH tunnel"),
    "mssql": _DB, "mysql": _DB, "postgresql": _DB, "redis": _DB, "mongodb": _DB,
    "http": ("Medium", "Web traffic is not encrypted", "Serve it over HTTPS"),
    "smtp": ("Medium", "Can be abused to send spam if relaying is open", "Disable open relay, require TLS"),
    "pop3": _MAIL, "imap": _MAIL,
    "msrpc": ("Medium", "Windows remote procedure calls exposed", "Block it from untrusted networks"),
    "printer": ("Medium", "Anyone on the network may be able to print", "Restrict access to the printer"),
    "dns": ("Low", "Name server is listening", "Disable recursion for outside clients"),
    "ssh": ("Low", "Encrypted, but open to password guessing", "Use key login and disable root login"),
    "https": _TLS, "smtps": _TLS, "imaps": _TLS, "pop3s": _TLS,
}
UNKNOWN = ("Medium", "Service not recognised", "Find which program owns this port; close it if not needed")

# TLS ports would answer a plain HTTP probe misleadingly; printers on 9100-9107 would print it.
NO_PROBE = {443, 465, 636, 993, 995, 8443, *range(9100, 9108)}


def parse_ports(spec):
    """'22,80,8000-8010' -> sorted list of ports. Raises ValueError on bad input."""
    ports = set()
    for part in spec.split(","):
        m = re.fullmatch(r"\s*(\d+)\s*(?:-\s*(\d+)\s*)?", part)
        if not m:
            raise ValueError(f"Invalid port entry: {part!r}")
        low, high = int(m[1]), int(m[2] or m[1])
        if not 1 <= low <= high <= 65535:
            raise ValueError(f"Ports must be between 1 and 65535, low-high: {part!r}")
        ports.update(range(low, high + 1))
    return sorted(ports)


def clean(text):
    """Banners come from remote machines: keep printable ASCII only (no terminal escape codes)."""
    return " ".join("".join(c if " " <= c <= "~" else " " for c in text).split())[:120]


def identify(port, raw):
    """Return (service, how it was detected)."""
    for pattern, service in SIGNATURES:
        if re.search(pattern, raw, re.IGNORECASE | re.DOTALL):
            return service, "banner"
    if port in PORT_NAMES:
        return PORT_NAMES[port], "port number"
    return "unknown", "none"


def read_banner(sock, port):
    sock.settimeout(BANNER_TIMEOUT)
    try:
        try:
            data = sock.recv(1024)  # SSH, FTP, SMTP and friends speak first
        except socket.timeout:
            if port in NO_PROBE:
                return ""
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            data = sock.recv(1024)
    except OSError:
        return ""
    return data.decode("latin-1")


def scan_port(ip, port, timeout):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.connect((ip, port))
            # Linux can connect a socket to itself on localhost, which is not a real service.
            if sock.getsockname() == sock.getpeername():
                return {"port": port, "state": "closed"}
        except ConnectionRefusedError:
            return {"port": port, "state": "closed"}
        except OSError:  # timeout, unreachable
            return {"port": port, "state": "filtered"}
        raw = read_banner(sock, port)

    service, detected_by = identify(port, raw)
    risk, reason, fix = RULES.get(service, UNKNOWN)
    banner = raw
    if raw.startswith("HTTP/"):  # the status line and Server header are the useful part
        server = re.search(r"^Server:.*$", raw, re.IGNORECASE | re.MULTILINE)
        banner = raw.splitlines()[0] + (f" | {server[0]}" if server else "")
    return {"port": port, "state": "open", "service": service, "detected_by": detected_by,
            "banner": clean(banner), "risk": risk, "reason": reason, "fix": fix}


def nmap_versions(ip, ports):
    """Ask Nmap for versions of ports already known to be open."""
    exe = shutil.which("nmap")
    if not exe:
        raise RuntimeError("Nmap is not installed or not on PATH")
    command = [exe, "-sV", "-Pn", "-p", ",".join(map(str, ports)), "-oX", "-", ip]
    xml = subprocess.run(command, capture_output=True, text=True, timeout=300, check=True).stdout
    versions = {}
    for node in ET.fromstring(xml).iter("port"):
        service = node.find("service")
        # method="table" is only Nmap's guess from the port number, so it is left out.
        if service is not None and service.get("method") == "probed":
            parts = (service.get(key) for key in ("name", "product", "version"))
            versions[int(node.get("portid"))] = clean(" ".join(filter(None, parts)))
    return versions


def scan(target, ports, threads=100, timeout=TIMEOUT, use_nmap=False):
    target = target.strip()
    if not target:
        raise ValueError("Target is empty")
    ip = socket.gethostbyname(target)  # shortcut: IPv4 only; use getaddrinfo when IPv6 is needed
    started, clock = datetime.now(), time.monotonic()

    with ThreadPoolExecutor(max_workers=max(1, min(threads, MAX_THREADS))) as pool:
        try:
            results = list(pool.map(lambda p: scan_port(ip, p, timeout), ports))
        except KeyboardInterrupt:
            pool.shutdown(cancel_futures=True)
            raise

    open_ports = [{k: v for k, v in r.items() if k != "state"} for r in results if r["state"] == "open"]
    states = [r["state"] for r in results]
    risks = [r["risk"] for r in open_ports]
    result = {
        "target": target,
        "ip": ip,
        "started": started.isoformat(timespec="seconds"),
        "ports_scanned": len(ports),
        "counts": {s: states.count(s) for s in ("open", "closed", "filtered")},
        "risk_summary": {level: risks.count(level) for level in ("High", "Medium", "Low")},
        "overall_risk": next((level for level in ("High", "Medium", "Low") if level in risks), "None"),
        "open_ports": open_ports,
        "notes": [],
    }
    if result["counts"]["filtered"] == len(ports):
        result["notes"].append("Every port is filtered: the host may be down, unreachable or behind a firewall.")
    if use_nmap and open_ports:
        try:
            versions = nmap_versions(ip, [r["port"] for r in open_ports])
            for row in open_ports:
                row["nmap"] = versions.get(row["port"], "")
        except (RuntimeError, OSError, subprocess.SubprocessError, ET.ParseError) as error:
            result["notes"].append(f"Nmap step skipped: {error}")
    result["duration_seconds"] = round(time.monotonic() - clock, 2)
    return result


def csv_safe(value):
    """Stop Excel from running a banner as a formula."""
    text = str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@")) else text


def save(result):
    """Write JSON and CSV reports, return their shared file name without extension."""
    REPORTS.mkdir(exist_ok=True)
    stem = f"scan_{datetime.now():%Y%m%d_%H%M%S_%f}_{result['ip']}"
    (REPORTS / f"{stem}.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    with open(REPORTS / f"{stem}.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, FIELDS)
        writer.writeheader()
        for row in result["open_ports"]:
            writer.writerow({key: csv_safe(row.get(key, "")) for key in FIELDS})
    return stem


def history():
    """Saved scan names, newest first."""
    return sorted((path.stem for path in REPORTS.glob("scan_*.json")), reverse=True)


def print_result(result):
    print(f"\nNetScope scan of {result['target']} ({result['ip']}): "
          f"{result['ports_scanned']} ports in {result['duration_seconds']} s\n")
    if result["open_ports"]:
        print(f"{'PORT':<7}{'SERVICE':<12}{'RISK':<8}{'DETECTED BY':<13}BANNER")
        for r in result["open_ports"]:
            print(f"{r['port']:<7}{r['service']:<12}{r['risk']:<8}{r['detected_by']:<13}{r['banner']}")
            if r.get("nmap"):
                print(f"{'':<7}nmap: {r['nmap']}")
    else:
        print("No open ports found.")
    counts = result["counts"]
    print(f"\nOpen: {counts['open']}  Closed: {counts['closed']}  Filtered: {counts['filtered']}"
          f"  Overall risk: {result['overall_risk']}")
    if result["open_ports"]:
        print("\nRecommendations:")
        for r in result["open_ports"]:
            print(f"  {r['port']} {r['service']} [{r['risk']}]: {r['reason']}. {r['fix']}.")
    for note in result["notes"]:
        print(f"\nNote: {note}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="NetScope port and service scanner")
    parser.add_argument("target", help="IP address or host name")
    parser.add_argument("-p", "--ports", default=DEFAULT_PORTS, help="e.g. 22,80,8000-8100 (default: %(default)s)")
    parser.add_argument("-t", "--threads", type=int, default=100, help=f"1-{MAX_THREADS} (default: %(default)s)")
    parser.add_argument("--timeout", type=float, default=TIMEOUT, help="seconds per port (default: %(default)s)")
    parser.add_argument("--nmap", action="store_true", help="add version details from Nmap if installed")
    args = parser.parse_args(argv)
    if not args.timeout > 0:
        parser.error("--timeout must be greater than 0")
    try:
        ports = parse_ports(args.ports)
        ip = socket.gethostbyname(args.target.strip() or "invalid.invalid")
        if ipaddress.ip_address(ip).is_global:
            print(f"Warning: {ip} is a public address. Scan it only if you have permission.")
        result = scan(args.target, ports, args.threads, args.timeout, args.nmap)
        stem = save(result)
    except KeyboardInterrupt:
        print("\nScan cancelled.")
        return 130
    except (ValueError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    print_result(result)
    print(f"\nReports: {REPORTS / stem}.json and .csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
