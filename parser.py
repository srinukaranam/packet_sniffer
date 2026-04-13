"""
parser.py — Protocol dissection for Phase 1
Extracts fields from Ethernet, IP, TCP, UDP, ICMP layers.
"""

from scapy.layers.l2 import Ether, ARP
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.dns import DNS
from dataclasses import dataclass, field
from typing import Optional
import time

# Human-readable TCP flag mapping
TCP_FLAGS = {
    "F": "FIN",
    "S": "SYN",
    "R": "RST",
    "P": "PSH",
    "A": "ACK",
    "U": "URG",
    "E": "ECE",
    "C": "CWR",
}

# Common port-to-service mapping
KNOWN_PORTS = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    8080: "HTTP-alt", 8443: "HTTPS-alt",
}


@dataclass
class ParsedPacket:
    """Structured representation of a captured packet."""
    timestamp: float
    size: int
    protocol: str = "Unknown"

    # Ethernet
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None
    ether_type: Optional[str] = None

    # IP
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    ttl: Optional[int] = None
    ip_version: Optional[int] = None

    # Transport
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    service: Optional[str] = None

    # TCP specific
    tcp_flags: Optional[str] = None
    tcp_flags_verbose: Optional[list] = field(default_factory=list)
    seq: Optional[int] = None
    ack: Optional[int] = None

    # ICMP specific
    icmp_type: Optional[int] = None
    icmp_code: Optional[int] = None
    icmp_meaning: Optional[str] = None

    # ARP specific
    arp_op: Optional[str] = None
    arp_src_ip: Optional[str] = None
    arp_dst_ip: Optional[str] = None

    # DNS specific
    dns_query: Optional[str] = None
    dns_type: Optional[str] = None


ICMP_TYPES = {
    0: "Echo Reply (ping reply)",
    3: "Destination Unreachable",
    5: "Redirect",
    8: "Echo Request (ping)",
    11: "Time Exceeded (TTL expired)",
    13: "Timestamp Request",
    14: "Timestamp Reply",
}

DNS_QTYPES = {1: "A", 2: "NS", 5: "CNAME", 15: "MX", 28: "AAAA", 255: "ANY"}


def lookup_service(port: int) -> Optional[str]:
    return KNOWN_PORTS.get(port)


def parse_tcp_flags(flag_str: str) -> list:
    return [TCP_FLAGS[f] for f in str(flag_str) if f in TCP_FLAGS]


def parse_packet(pkt) -> Optional[ParsedPacket]:
    """
    Main parsing function. Takes a raw Scapy packet,
    returns a ParsedPacket dataclass or None if unrecognised.
    """
    result = ParsedPacket(
        timestamp=time.time(),
        size=len(pkt),
    )

    # ── Ethernet layer ──────────────────────────────────────────
    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        result.src_mac = eth.src
        result.dst_mac = eth.dst
        result.ether_type = hex(eth.type)

    # ── ARP ─────────────────────────────────────────────────────
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        result.protocol = "ARP"
        result.arp_op = "Request" if arp.op == 1 else "Reply"
        result.arp_src_ip = arp.psrc
        result.arp_dst_ip = arp.pdst
        result.src_mac = arp.hwsrc
        return result

    # ── IP layer ─────────────────────────────────────────────────
    if not pkt.haslayer(IP):
        result.protocol = "Non-IP"
        return result

    ip = pkt[IP]
    result.src_ip = ip.src
    result.dst_ip = ip.dst
    result.ttl = ip.ttl
    result.ip_version = ip.version

    # ── ICMP ─────────────────────────────────────────────────────
    if pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        result.protocol = "ICMP"
        result.icmp_type = icmp.type
        result.icmp_code = icmp.code
        result.icmp_meaning = ICMP_TYPES.get(icmp.type, f"Type {icmp.type}")
        return result

    # ── TCP ──────────────────────────────────────────────────────
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        result.protocol = "TCP"
        result.src_port = tcp.sport
        result.dst_port = tcp.dport
        result.tcp_flags = str(tcp.flags)
        result.tcp_flags_verbose = parse_tcp_flags(str(tcp.flags))
        result.seq = tcp.seq
        result.ack = tcp.ack
        result.service = lookup_service(tcp.dport) or lookup_service(tcp.sport)

        # Refine protocol name if we recognise the service
        if result.service:
            result.protocol = result.service

        # ── DNS over TCP (rare but valid) ──
        if pkt.haslayer(DNS):
            _parse_dns(pkt, result)
        return result

    # ── UDP ──────────────────────────────────────────────────────
    if pkt.haslayer(UDP):
        udp = pkt[UDP]
        result.protocol = "UDP"
        result.src_port = udp.sport
        result.dst_port = udp.dport
        result.service = lookup_service(udp.dport) or lookup_service(udp.sport)

        if result.service:
            result.protocol = result.service

        # ── DNS over UDP ──
        if pkt.haslayer(DNS):
            _parse_dns(pkt, result)
        return result

    return result


def _parse_dns(pkt, result: ParsedPacket):
    """Extract DNS query name and record type."""
    dns = pkt[DNS]
    result.protocol = "DNS"
    if dns.qd:
        try:
            result.dns_query = dns.qd.qname.decode("utf-8").rstrip(".")
            result.dns_type = DNS_QTYPES.get(dns.qd.qtype, str(dns.qd.qtype))
        except Exception:
            result.dns_query = str(dns.qd.qname)
