#!/usr/bin/env python3

import sys
import json
import socket
import requests
from ipwhois import IPWhois
from concurrent.futures import ThreadPoolExecutor, as_completed
from rich import print
from rich.panel import Panel
from rich.table import Table
from rich.console import Console
import dns.resolver
from pyfiglet import Figlet

console = Console()

# --- ip-api fields requested (keeps the same field keys as the API)
IPAPI_FIELDS = ",".join([
    "status","message","continent","continentCode","country","countryCode",
    "region","regionName","city","district","zip","lat","lon","timezone",
    "offset","currency","isp","org","as","asname","reverse","mobile","proxy",
    "hosting","query"
])

# --- endpoints for free lookups (fallbacks included)
ENDPOINTS = {
    "ip-api": f"http://ip-api.com/json/{{ip}}?fields={IPAPI_FIELDS}",
    "ipinfo": "https://ipinfo.io/{ip}/json",
    "ipapi": "https://ipapi.co/{ip}/json/"
}

def print_banner():
    """Render and print the ASCII banner for the tool."""
    f = Figlet(font="slant")
    banner = f.renderText("IPHunter")
    console.print(f"[bold red]{banner}[/bold red]")

def fetch_json(url, timeout=6):
    """Perform a GET request and return parsed JSON or an error dict."""
    try:
        r = requests.get(url, timeout=timeout)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        return {"error": str(e)}

def reverse_dns(ip):
    """Perform a PTR lookup using the system resolver; return hostname or None."""
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except Exception:
        return None

def rdap_lookup(ip):
    """Query RDAP/WHOIS via ipwhois and return a normalized subset or error."""
    try:
        obj = IPWhois(ip)
        res = obj.lookup_rdap(depth=1)
        out = {
            "asn": res.get("asn"),
            "asn_cidr": res.get("asn_cidr"),
            "asn_country_code": res.get("asn_country_code"),
            "network": res.get("network", {}),
            "objects": res.get("objects", {})
        }
        return out
    except Exception as e:
        return {"error": str(e)}

def collect_ip_api(ip):
    """Collect ip-api JSON for the given IP."""
    return fetch_json(ENDPOINTS["ip-api"].format(ip=ip))

def collect_ipinfo(ip):
    """Collect ipinfo JSON for the given IP."""
    return fetch_json(ENDPOINTS["ipinfo"].format(ip=ip))

def collect_ipapi(ip):
    """Collect ipapi JSON for the given IP."""
    return fetch_json(ENDPOINTS["ipapi"].format(ip=ip))

# Mapping of API field keys to human-friendly labels
IPAPI_LABELS = {
    "status": "Status",
    "message": "Message",
    "continent": "Continent",
    "continentCode": "Continent Code",
    "country": "Country",
    "countryCode": "Country Code",
    "region": "Region",
    "regionName": "Region Name",
    "city": "City",
    "district": "District",
    "zip": "ZIP",
    "lat": "Latitude",
    "lon": "Longitude",
    "timezone": "Timezone",
    "offset": "UTC Offset",
    "currency": "Currency",
    "isp": "ISP",
    "org": "Organization",
    "as": "ASN",
    "asname": "ASN Name",
    "reverse": "Reverse DNS",
    "mobile": "Mobile",
    "proxy": "Proxy",
    "hosting": "Hosting",
    "query": "Query"
}

def print_ipapi_block(ipapi_data):
    """Print the ip-api primary block with labeled fields.
    Labels are orange; values are white.
    """
    console.rule("[bold cyan]by KAYA SLXS")
    if not isinstance(ipapi_data, dict):
        console.print("[red]ip-api returned unexpected format[/red]")
        return

    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Field", style="bold")
    table.add_column("Value", overflow="fold")

    # Use the ordered list of fields but display friendly labels
    fields = [
        "status","query","message","continent","continentCode","country","countryCode",
        "region","regionName","city","district","zip","lat","lon","timezone",
        "offset","currency","isp","org","as","asname","reverse","mobile","proxy",
        "hosting"
    ]

    for f in fields:
        label = IPAPI_LABELS.get(f, f)
        val = ipapi_data.get(f, "-")
        if isinstance(val, bool):
            val = str(val)
        # label in orange, value in white
        table.add_row(f"[orange1]{label}[/orange1]", f"[white]{str(val)}[/white]")

    console.print(table)
    console.rule()

def pretty_print(ip, results, ip_version):
    """Aggregate and pretty-print collected results.
    Field labels are orange; values are white.
    """
    ipapi = results.get("ip-api", {})
    print_ipapi_block(ipapi)

    console.print(Panel.fit(f"[bold]Aggregated summary for {ip} ({ip_version})[/bold]"))
    t = Table(show_header=True, header_style="bold magenta")
    t.add_column("Field")
    t.add_column("Value", overflow="fold")

    rdap = results.get("rdap", {})
    rev = results.get("reverse_dns")
    dnsbl = results.get("dnsbl")
    ipinfo = results.get("ipinfo", {})
    ipapi_other = results.get("ipapi", {})

    def pick(*keys):
        for k in keys:
            for src in (ipapi, ipinfo, ipapi_other):
                if isinstance(src, dict) and src.get(k):
                    return src.get(k)
        return None

    # Prepare rows with friendly labels and values
    rows = [
        ("IP", ip),
        ("IP Version", ip_version),
        ("Reverse DNS (PTR)", rev or "-"),
        ("Country", str(pick("country", "country_name") or "-")),
        ("Region / State", str(pick("regionName", "region") or "-")),
        ("City", str(pick("city") or "-")),
        ("Coordinates", f"{pick('lat')}, {pick('lon')}" if pick("lat") and pick("lon") else "-"),
        ("Timezone", str(pick("timezone") or "-")),
        ("ISP", str(pick("isp") or "-")),
        ("Organization", str(pick("org") or "-")),
        ("ASN", str(pick("as") or rdap.get("asn") or "-")),
        ("ASN CIDR", str(rdap.get("asn_cidr") or "-")),
        ("ASN Country", str(rdap.get("asn_country_code") or "-"))
    ]

    for label, value in rows:
        t.add_row(f"[orange1]{label}[/orange1]", f"[white]{value}[/white]")

    console.print(t)

    console.print(Panel.fit("[bold]RDAP / WHOIS (summary)[/bold]"))
    if isinstance(rdap, dict) and rdap.get("error"):
        console.print(f"[red]RDAP error:[/red] {rdap['error']}")
    else:
        net = rdap.get("network") or {}
        if net:
            net_table = Table(show_header=False)
            net_table.add_column("k")
            net_table.add_column("v", overflow="fold")
            net_table.add_row("[orange1]Name[/orange1]", f"[white]{str(net.get('name') or '-') }[/white]")
            net_table.add_row("[orange1]Handle[/orange1]", f"[white]{str(net.get('handle') or '-') }[/white]")
            net_table.add_row("[orange1]CIDR[/orange1]", f"[white]{str(net.get('cidr') or '-') }[/white]")
            net_table.add_row("[orange1]Start Address[/orange1]", f"[white]{str(net.get('start_address') or '-') }[/white]")
            net_table.add_row("[orange1]End Address[/orange1]", f"[white]{str(net.get('end_address') or '-') }[/white]")
            console.print(net_table)
        else:
            console.print("-")

    console.rule("[bold green]End of Report")

def detect_ip_version(ip):
    """Return 'IPv4' or 'IPv6' or None if invalid."""
    try:
        socket.inet_pton(socket.AF_INET, ip)
        return "IPv4"
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, ip)
        return "IPv6"
    except OSError:
        pass
    return None

def run(ip):
    """Main orchestration: validate IP, run collectors in parallel, then print."""
    ip_version = detect_ip_version(ip)
    if ip_version is None:
        console.print(f"[red]Error:[/red] Invalid IP address: {ip}")
        return

    results = {}
    collectors = {
        "ip-api": collect_ip_api,
        "ipinfo": collect_ipinfo,
        "ipapi": collect_ipapi,
        "rdap": rdap_lookup
    }

    with ThreadPoolExecutor(max_workers=6) as ex:
        futures = {ex.submit(func, ip): name for name, func in collectors.items()}
        for fut in as_completed(futures):
            name = futures[fut]
            try:
                results[name] = fut.result()
            except Exception as e:
                results[name] = {"error": str(e)}

    results["reverse_dns"] = reverse_dns(ip)
    # DNSBL only for IPv4 in this simple implementation

    pretty_print(ip, results, ip_version)

if __name__ == "__main__":
    print_banner()
    # Use CLI argument if provided, otherwise prompt interactively
    if len(sys.argv) == 2:
        ip = sys.argv[1].strip()
    else:
        try:
            ip = console.input("[bold yellow]Enter IP address:[/bold yellow] ").strip()
        except KeyboardInterrupt:
            console.print("\n[red]Cancelled.[/red]")
            sys.exit(1)

    if not ip:
        console.print("[red]Error: IP address cannot be empty.[/red]")
        sys.exit(1)

    run(ip)