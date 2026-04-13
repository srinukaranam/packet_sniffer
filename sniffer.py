"""
sniffer.py — Phase 5: Full Packet Sniffer
Includes: capture, logging, HTTP/DNS parsing, threat detection,
          GeoIP lookup, OS fingerprinting, credential detection
Usage:
    sudo python3 sniffer.py -i eth0
    sudo python3 sniffer.py -i eth0 -f "tcp"
    sudo python3 sniffer.py -i eth0 -c 200
    python3 sniffer.py --report
    python3 sniffer.py --creds       # show captured credentials
    python3 sniffer.py --hosts       # show fingerprinted hosts
"""

import argparse
import sys
import signal
import os
from collections import defaultdict

from scapy.all import sniff
from rich.live    import Live
from rich.console import Console
from rich.table   import Table
from rich.panel   import Panel
from rich         import box

from parser      import parse_packet
from display     import make_table, packet_row, print_banner, print_summary
from database    import (init_db, log_packet, log_alert,
                          get_protocol_stats, get_top_talkers,
                          get_dns_queries, get_http_requests, get_alerts)
from http_parser import parse_http
from detector    import ThreatDetector, Alert
from geoip       import geo
from fingerprint import OSFingerprinter
from creds       import CredentialDetector, CredentialFind

console     = Console()
stats       = defaultdict(int)
detector    = ThreatDetector()
fingerprinter = OSFingerprinter()
cred_detector = CredentialDetector()

# In-memory stores for Phase 5 results
cred_finds  = []
os_guesses  = {}

SEV_COLOR = {
    "LOW":      "dim yellow",
    "MEDIUM":   "yellow",
    "HIGH":     "red",
    "CRITICAL": "bold red",
}


def print_alert(alert: Alert):
    color = SEV_COLOR.get(alert.severity, "red")
    console.print(
        f"\n[{color}][!] {alert.severity} — {alert.alert_type}[/{color}]  "
        f"[dim]{alert.description}[/dim]\n"
        f"    [dim]Evidence: {alert.evidence}[/dim]\n"
    )


def print_cred(find: CredentialFind):
    console.print(
        f"\n[bold red][CRED][/bold red] "
        f"[yellow]{find.protocol}[/yellow] "
        f"[dim]{find.src_ip} -> {find.dst_ip}[/dim]  "
        f"[bold]{find.cred_type}:[/bold] [red]{find.value}[/red]"
    )


def print_os_guess(guess):
    color = "green" if guess.confidence == "High" else "yellow" if guess.confidence == "Medium" else "dim"
    console.print(
        f"[{color}][OS][/{color}] "
        f"[cyan]{guess.ip}[/cyan]  "
        f"[bold]{guess.os_name}[/bold]  "
        f"[dim]({guess.confidence} confidence) {guess.evidence}[/dim]"
    )


def handle_packet(pkt, table, live):
    parsed = parse_packet(pkt)
    if parsed is None:
        return

    stats[parsed.protocol] += 1

    # ── HTTP deep parse ───────────────────────────────────────────
    http_info = parse_http(pkt)
    if http_info:
        parsed.protocol = "HTTP"
        stats["HTTP"] += 1

    # ── Log to database ───────────────────────────────────────────
    try:
        log_packet(parsed, http_info)
    except Exception:
        pass

    # ── Threat detection ──────────────────────────────────────────
    alerts = detector.analyze(parsed)
    for alert in alerts:
        live.stop()
        print_alert(alert)
        live.start()
        try:
            log_alert(
                alert_type  = alert.alert_type,
                severity    = alert.severity,
                src_ip      = alert.src_ip,
                dst_ip      = alert.dst_ip,
                description = alert.description,
                evidence    = alert.evidence,
            )
        except Exception:
            pass

    # ── OS fingerprinting ─────────────────────────────────────────
    guess = fingerprinter.analyze(pkt, parsed)
    if guess:
        os_guesses[guess.ip] = guess
        live.stop()
        print_os_guess(guess)
        live.start()

    # ── Credential detection ──────────────────────────────────────
    finds = cred_detector.analyze(pkt, parsed)
    for find in finds:
        cred_finds.append(find)
        live.stop()
        print_cred(find)
        live.start()

    # ── Display packet ────────────────────────────────────────────
    packet_row(table, parsed, http_info)
    live.refresh()


def start_live_capture(interface: str, bpf_filter: str, count: int):
    print_banner(interface, bpf_filter)
    table = make_table()

    with Live(table, console=console, refresh_per_second=4) as live:
        def callback(pkt):
            handle_packet(pkt, table, live)
        try:
            sniff(
                iface  = interface,
                filter = bpf_filter,
                prn    = callback,
                count  = count,
                store  = False,
            )
        except KeyboardInterrupt:
            pass


def show_report():
    console.print("\n[bold cyan]── Capture Report ──[/bold cyan]\n")

    console.print("[bold]Protocol breakdown:[/bold]")
    for proto, count in get_protocol_stats().items():
        bar = "█" * min(count, 50)
        console.print(f"  {proto:<12} {bar} [dim]{count}[/dim]")

    console.print("\n[bold]Top talkers:[/bold]")
    t = Table(box=box.SIMPLE_HEAD, header_style="bold dim")
    t.add_column("IP",      style="cyan")
    t.add_column("Packets", justify="right")
    t.add_column("Bytes",   justify="right")
    for row in get_top_talkers(8):
        t.add_row(row["src_ip"] or "—", str(row["cnt"]), str(row["total_bytes"] or 0))
    console.print(t)

    dns = get_dns_queries(10)
    if dns:
        console.print("\n[bold]DNS queries:[/bold]")
        for row in dns:
            console.print(f"  [{row['dns_type']}] {row['dns_query']}  [dim]x{row['cnt']}[/dim]")

    http = get_http_requests(10)
    if http:
        console.print("\n[bold]HTTP requests:[/bold]")
        ht = Table(box=box.SIMPLE_HEAD, header_style="bold dim")
        ht.add_column("Time",   style="dim", width=10)
        ht.add_column("Method", width=8)
        ht.add_column("Host",   style="cyan")
        ht.add_column("URL")
        ht.add_column("Status", justify="right", width=7)
        for row in http:
            ht.add_row(
                str(row["timestamp"])[-8:],
                row["http_method"] or "—",
                row["http_host"]   or "—",
                row["http_url"]    or "—",
                str(row["http_status"]) if row["http_status"] else "—",
            )
        console.print(ht)

    alerts = get_alerts()
    if alerts:
        console.print(f"\n[bold red]Alerts fired: {len(alerts)}[/bold red]")
        at = Table(box=box.SIMPLE_HEAD, header_style="bold dim")
        at.add_column("Time",      style="dim", width=10)
        at.add_column("Severity",  width=10)
        at.add_column("Type",      width=18)
        at.add_column("Source IP", style="cyan")
        at.add_column("Description")
        for a in alerts:
            color = SEV_COLOR.get(a["severity"], "white")
            at.add_row(
                str(a["timestamp"])[-8:],
                f"[{color}]{a['severity']}[/{color}]",
                a["alert_type"],
                a["src_ip"] or "—",
                a["description"],
            )
        console.print(at)


def show_hosts():
    """Show all OS-fingerprinted hosts."""
    guesses = fingerprinter.get_all()
    if not guesses:
        console.print("[dim]No hosts fingerprinted yet.[/dim]")
        return

    console.print("\n[bold cyan]── OS Fingerprints ──[/bold cyan]")
    t = Table(box=box.SIMPLE_HEAD, header_style="bold dim")
    t.add_column("IP",         style="cyan", width=18)
    t.add_column("OS Guess",   width=30)
    t.add_column("Confidence", width=10)
    t.add_column("TTL",        width=6,  justify="right")
    t.add_column("TCP Window", width=12, justify="right")
    t.add_column("Evidence")
    for ip, g in guesses.items():
        color = "green" if g.confidence == "High" else "yellow" if g.confidence == "Medium" else "dim"
        t.add_row(
            ip, g.os_name,
            f"[{color}]{g.confidence}[/{color}]",
            str(g.ttl), str(g.window), g.evidence
        )
    console.print(t)


def show_creds():
    """Show all captured credentials."""
    if not cred_finds:
        console.print("[dim]No cleartext credentials detected.[/dim]")
        return

    console.print(f"\n[bold red]── Cleartext Credentials Captured: {len(cred_finds)} ──[/bold red]")
    t = Table(box=box.SIMPLE_HEAD, header_style="bold dim")
    t.add_column("Protocol", width=10)
    t.add_column("Source IP", style="cyan", width=18)
    t.add_column("Dest IP",   style="cyan", width=18)
    t.add_column("Type",      width=14)
    t.add_column("Value",     style="bold red")
    for f in cred_finds:
        t.add_row(f.protocol, f.src_ip, f.dst_ip, f.cred_type, f.value)
    console.print(t)


def shutdown(sig, frame):
    console.print("\n[bold yellow]Stopping...[/bold yellow]")
    print_summary(stats)
    show_report()
    show_hosts()
    show_creds()
    sys.exit(0)


def build_arg_parser():
    p = argparse.ArgumentParser(description="Phase 5 Packet Sniffer")
    p.add_argument("-i", "--interface", default=None)
    p.add_argument("-f", "--filter",    default="", dest="bpf")
    p.add_argument("-c", "--count",     type=int, default=0)
    p.add_argument("--report",          action="store_true", help="Show DB report")
    p.add_argument("--hosts",           action="store_true", help="Show OS fingerprints")
    p.add_argument("--creds",           action="store_true", help="Show captured credentials")
    return p


def check_root():
    if os.geteuid() != 0:
        console.print("[bold red]Error:[/bold red] Run with sudo.")
        sys.exit(1)


def main():
    args = build_arg_parser().parse_args()
    signal.signal(signal.SIGINT, shutdown)
    init_db()

    if args.report:
        show_report()
        return
    if args.hosts:
        console.print("[dim]Note: OS fingerprints are in-memory only. Run a live capture to populate.[/dim]")
        return
    if args.creds:
        console.print("[dim]Note: Credentials are in-memory only. Run a live capture to populate.[/dim]")
        return

    check_root()
    start_live_capture(args.interface, args.bpf, args.count)
    print_summary(stats)
    show_report()
    show_hosts()
    show_creds()


if __name__ == "__main__":
    main()
