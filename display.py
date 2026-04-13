"""
display.py — Phase 2 updated: accepts http_info in packet_row()
"""

from rich.console import Console
from rich.table import Table
from rich.text import Text
from rich.panel import Panel
from rich.live import Live
from rich import box
import datetime

from parser import ParsedPacket

console = Console()

PROTO_COLORS = {
    "TCP": "cyan", "UDP": "blue", "ICMP": "yellow",
    "ARP": "magenta", "DNS": "green", "HTTP": "bright_green",
    "HTTPS": "bright_cyan", "SSH": "bright_magenta",
    "FTP": "red", "Telnet": "bright_red", "SMB": "red",
    "RDP": "red", "DHCP": "bright_blue", "Non-IP": "dim white",
    "Unknown": "dim white",
}

FLAG_COLORS = {
    "SYN": "green", "ACK": "blue", "FIN": "yellow",
    "RST": "red", "PSH": "cyan", "URG": "magenta",
}


def proto_text(proto: str) -> Text:
    color = PROTO_COLORS.get(proto, "white")
    return Text(f" {proto:<8}", style=f"bold {color}")


def flags_text(flags: list) -> str:
    return " ".join(flags) if flags else ""


def format_endpoint(ip: str, port: int = None, service: str = None) -> str:
    if ip and port:
        svc = f"/{service}" if service else ""
        return f"{ip}:{port}{svc}"
    return ip or "—"


def make_table() -> Table:
    table = Table(
        box=box.SIMPLE_HEAD,
        show_header=True,
        header_style="bold dim",
        expand=True,
        padding=(0, 1),
    )
    table.add_column("Time",   style="dim",        width=10, no_wrap=True)
    table.add_column("Proto",  width=11,            no_wrap=True)
    table.add_column("Source", style="white",       min_width=22)
    table.add_column("→ Dest", style="white",       min_width=22)
    table.add_column("Info",   style="dim white",   ratio=1)
    table.add_column("Bytes",  style="dim",         width=7, justify="right")
    return table


def packet_row(table: Table, pkt: ParsedPacket, http_info: dict = None):
    ts    = datetime.datetime.fromtimestamp(pkt.timestamp).strftime("%H:%M:%S")
    proto = proto_text(pkt.protocol)

    if http_info:
        src  = format_endpoint(pkt.src_ip, pkt.src_port)
        dst  = format_endpoint(pkt.dst_ip, pkt.dst_port)
        method = http_info.get("method", "?")
        host   = http_info.get("host", "")
        url    = http_info.get("url", "/")
        status = http_info.get("status", "")
        if method == "RESPONSE":
            info = f"HTTP {status} {url}"
        else:
            info = f"{method} {host}{url}"

    elif pkt.protocol == "ARP":
        src  = pkt.arp_src_ip or pkt.src_mac or "—"
        dst  = pkt.arp_dst_ip or "—"
        info = f"ARP {pkt.arp_op}: who has {pkt.arp_dst_ip}? Tell {pkt.arp_src_ip}"

    elif pkt.protocol == "ICMP":
        src  = pkt.src_ip or "—"
        dst  = pkt.dst_ip or "—"
        info = pkt.icmp_meaning or f"type={pkt.icmp_type} code={pkt.icmp_code}"

    elif pkt.protocol == "DNS":
        src  = format_endpoint(pkt.src_ip, pkt.src_port)
        dst  = format_endpoint(pkt.dst_ip, pkt.dst_port)
        info = f"Query {pkt.dns_type}: {pkt.dns_query}" if pkt.dns_query else "DNS"

    elif pkt.src_port:
        src  = format_endpoint(pkt.src_ip, pkt.src_port)
        dst  = format_endpoint(pkt.dst_ip, pkt.dst_port, pkt.service)
        if pkt.tcp_flags_verbose:
            info = f"Flags: [{flags_text(pkt.tcp_flags_verbose)}]  seq={pkt.seq}"
        else:
            info = "UDP datagram"
    else:
        src  = pkt.src_ip or pkt.src_mac or "—"
        dst  = pkt.dst_ip or pkt.dst_mac or "—"
        info = pkt.ether_type or "—"

    table.add_row(ts, proto, src, dst, info, str(pkt.size))


def print_banner(interface: str, filters: str):
    console.print(Panel(
        f"[bold cyan]Packet Sniffer v2[/bold cyan]  |  "
        f"Interface: [yellow]{interface}[/yellow]  |  "
        f"Filter: [green]{filters or 'none'}[/green]  |  "
        f"[dim]Logging to SQLite[/dim]\n"
        f"[dim]Press Ctrl+C to stop and see report[/dim]",
        box=box.ROUNDED, expand=False,
    ))


def print_summary(stats: dict):
    console.print("\n[bold]Capture summary[/bold]")
    for proto, count in sorted(stats.items(), key=lambda x: -x[1]):
        bar = "█" * min(count, 40)
        console.print(f"  {proto:<12} {bar} [dim]{count}[/dim]")
