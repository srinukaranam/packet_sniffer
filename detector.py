"""
detector.py — Phase 3: Threat Detection Engine
Detects: port scans, ARP spoofing, ICMP floods, DNS tunneling
Each detector is stateful — it tracks history across packets.
"""

import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional
from parser import ParsedPacket


# ── Alert dataclass ───────────────────────────────────────────────────────────

@dataclass
class Alert:
    alert_type:  str
    severity:    str          # LOW / MEDIUM / HIGH / CRITICAL
    src_ip:      Optional[str]
    dst_ip:      Optional[str]
    description: str
    evidence:    str
    timestamp:   float = field(default_factory=time.time)


# ── Thresholds (tune these as you learn) ─────────────────────────────────────

PORT_SCAN_WINDOW     = 5       # seconds to look back
PORT_SCAN_THRESHOLD  = 10      # unique ports hit in that window = scan

ICMP_FLOOD_WINDOW    = 1       # seconds
ICMP_FLOOD_THRESHOLD = 20      # pings per second = flood

DNS_LONG_QUERY       = 50      # chars — suspiciously long subdomain
DNS_FREQ_WINDOW      = 5       # seconds
DNS_FREQ_THRESHOLD   = 15      # DNS queries in window = tunneling suspect

ARP_TABLE_TTL        = 60      # seconds before we forget an ARP mapping


# ── Detector class ────────────────────────────────────────────────────────────

class ThreatDetector:
    """
    Stateful detector — call .analyze(packet) for every packet.
    Returns a list of Alert objects (empty list = no threats).
    """

    def __init__(self):
        # Port scan tracking: src_ip -> list of (timestamp, dst_port)
        self._port_hits: dict = defaultdict(list)

        # ICMP flood tracking: src_ip -> list of timestamps
        self._icmp_times: dict = defaultdict(list)

        # ARP table: ip -> (mac, last_seen)
        self._arp_table: dict = {}

        # DNS tracking: src_ip -> list of (timestamp, query)
        self._dns_times: dict = defaultdict(list)

        # Already-alerted IPs in current window (avoid spam)
        self._alerted_scan:  set = set()
        self._alerted_flood: set = set()


    def analyze(self, pkt: ParsedPacket) -> list[Alert]:
        """Main entry point — returns list of Alerts for this packet."""
        alerts = []
        now = time.time()

        if pkt.protocol in ("TCP", "SSH", "HTTP", "HTTPS", "FTP",
                            "Telnet", "SMB", "RDP"):
            a = self._check_port_scan(pkt, now)
            if a:
                alerts.append(a)

        if pkt.protocol == "ICMP":
            a = self._check_icmp_flood(pkt, now)
            if a:
                alerts.append(a)

        if pkt.protocol == "ARP":
            a = self._check_arp_spoof(pkt, now)
            if a:
                alerts.append(a)

        if pkt.protocol == "DNS":
            results = self._check_dns_tunnel(pkt, now)
            alerts.extend(results)

        return alerts


    # ── Port Scan Detector ────────────────────────────────────────

    def _check_port_scan(self, pkt: ParsedPacket, now: float) -> Optional[Alert]:
        """
        Flags an IP that hits many different destination ports
        in a short time window — classic SYN scan signature.
        """
        if not pkt.src_ip or not pkt.dst_port:
            return None

        # Only flag on SYN packets (connection initiation)
        if pkt.tcp_flags and "S" in pkt.tcp_flags and "A" not in pkt.tcp_flags:
            src = pkt.src_ip
            self._port_hits[src].append((now, pkt.dst_port))

            # Drop entries older than the window
            self._port_hits[src] = [
                (t, p) for t, p in self._port_hits[src]
                if now - t <= PORT_SCAN_WINDOW
            ]

            unique_ports = set(p for _, p in self._port_hits[src])

            if len(unique_ports) >= PORT_SCAN_THRESHOLD:
                if src not in self._alerted_scan:
                    self._alerted_scan.add(src)
                    # Reset after window so we can re-alert
                    def _reset(ip=src):
                        time.sleep(PORT_SCAN_WINDOW)
                        self._alerted_scan.discard(ip)
                    import threading
                    threading.Thread(target=_reset, daemon=True).start()

                    return Alert(
                        alert_type  = "PORT_SCAN",
                        severity    = "HIGH",
                        src_ip      = src,
                        dst_ip      = pkt.dst_ip,
                        description = f"Port scan detected from {src}",
                        evidence    = f"{len(unique_ports)} unique ports hit in "
                                      f"{PORT_SCAN_WINDOW}s: {sorted(unique_ports)[:15]}",
                    )
        return None


    # ── ICMP Flood Detector ───────────────────────────────────────

    def _check_icmp_flood(self, pkt: ParsedPacket, now: float) -> Optional[Alert]:
        """
        Flags an IP sending a large number of ICMP Echo Requests
        per second — classic ping flood / DoS signature.
        """
        if not pkt.src_ip:
            return None

        # Only count Echo Requests (type 8), not replies
        if pkt.icmp_type != 8:
            return None

        src = pkt.src_ip
        self._icmp_times[src].append(now)

        # Keep only timestamps in the current window
        self._icmp_times[src] = [
            t for t in self._icmp_times[src]
            if now - t <= ICMP_FLOOD_WINDOW
        ]

        count = len(self._icmp_times[src])

        if count >= ICMP_FLOOD_THRESHOLD:
            if src not in self._alerted_flood:
                self._alerted_flood.add(src)

                import threading
                def _reset(ip=src):
                    time.sleep(ICMP_FLOOD_WINDOW * 3)
                    self._alerted_flood.discard(ip)
                threading.Thread(target=_reset, daemon=True).start()

                return Alert(
                    alert_type  = "ICMP_FLOOD",
                    severity    = "MEDIUM",
                    src_ip      = src,
                    dst_ip      = pkt.dst_ip,
                    description = f"ICMP flood from {src}",
                    evidence    = f"{count} Echo Requests in {ICMP_FLOOD_WINDOW}s",
                )
        return None


    # ── ARP Spoofing Detector ─────────────────────────────────────

    def _check_arp_spoof(self, pkt: ParsedPacket, now: float) -> Optional[Alert]:
        """
        Detects when two different MACs claim the same IP —
        classic ARP cache poisoning / MITM setup.
        """
        if not pkt.arp_src_ip or not pkt.src_mac:
            return None

        ip  = pkt.arp_src_ip
        mac = pkt.src_mac.lower()

        if ip in self._arp_table:
            known_mac, last_seen = self._arp_table[ip]

            # Refresh TTL — same MAC, just update timestamp
            if known_mac == mac:
                self._arp_table[ip] = (mac, now)
                return None

            # Different MAC claiming same IP — spoof detected!
            # (ignore if old entry has expired)
            if now - last_seen <= ARP_TABLE_TTL:
                return Alert(
                    alert_type  = "ARP_SPOOF",
                    severity    = "CRITICAL",
                    src_ip      = ip,
                    dst_ip      = None,
                    description = f"ARP spoofing detected! IP {ip} claimed by two MACs",
                    evidence    = f"Known MAC: {known_mac} | New MAC: {mac}",
                )

        # Record new mapping
        self._arp_table[ip] = (mac, now)
        return None


    # ── DNS Tunneling Detector ────────────────────────────────────

    def _check_dns_tunnel(self, pkt: ParsedPacket, now: float) -> list[Alert]:
        """
        Two heuristics for DNS tunneling:
        1. Unusually long subdomain (data encoded in DNS query)
        2. Very high frequency of DNS queries from one IP
        """
        alerts = []

        if not pkt.dns_query or not pkt.src_ip:
            return alerts

        src   = pkt.src_ip
        query = pkt.dns_query

        # Heuristic 1 — long subdomain
        subdomain = query.split(".")[0] if "." in query else query
        if len(subdomain) >= DNS_LONG_QUERY:
            alerts.append(Alert(
                alert_type  = "DNS_TUNNEL_LONG",
                severity    = "MEDIUM",
                src_ip      = src,
                dst_ip      = pkt.dst_ip,
                description = f"Suspiciously long DNS subdomain from {src}",
                evidence    = f"Query: {query[:80]}  (subdomain len={len(subdomain)})",
            ))

        # Heuristic 2 — high query frequency
        self._dns_times[src].append(now)
        self._dns_times[src] = [
            t for t in self._dns_times[src]
            if now - t <= DNS_FREQ_WINDOW
        ]

        if len(self._dns_times[src]) >= DNS_FREQ_THRESHOLD:
            alerts.append(Alert(
                alert_type  = "DNS_TUNNEL_FREQ",
                severity    = "MEDIUM",
                src_ip      = src,
                dst_ip      = pkt.dst_ip,
                description = f"High DNS query frequency from {src}",
                evidence    = f"{len(self._dns_times[src])} queries in {DNS_FREQ_WINDOW}s",
            ))
            # Reset to avoid alert spam
            self._dns_times[src] = []

        return alerts
