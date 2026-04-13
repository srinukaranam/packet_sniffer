"""
fingerprint.py — Phase 5: Passive OS Fingerprinting
Identifies the operating system of remote hosts by analysing
TCP/IP header fields — without sending a single extra packet.

Technique: Every OS has slightly different default values for:
  - IP TTL (Time To Live)
  - TCP Window Size
  - TCP Options order

This is called "passive fingerprinting" — it is completely silent
and cannot be detected by the target.
"""

from dataclasses import dataclass
from typing import Optional
from scapy.layers.inet import IP, TCP
from parser import ParsedPacket


@dataclass
class OSGuess:
    ip:         str
    os_name:    str
    confidence: str        # High / Medium / Low
    ttl:        int
    window:     int
    evidence:   str


# ── TTL-based OS fingerprinting ───────────────────────────────────────────────
# Every OS starts with a different default TTL.
# By the time a packet arrives, TTL has been decremented by each hop.
# We round up to the nearest known default to identify the OS.

TTL_MAP = [
    (32,  "Windows 95/98"),
    (64,  "Linux / macOS / iOS / Android"),
    (128, "Windows (XP/7/8/10/11)"),
    (200, "Metasploitable / older Linux"),
    (255, "Cisco IOS / Solaris / FreeBSD / Metasploitable2"),
]

def ttl_to_os(ttl: int) -> tuple[str, str]:
    """
    Given an observed TTL, return (os_guess, confidence).
    We round up to the nearest standard initial TTL value.
    """
    if ttl <= 0:
        return "Unknown", "Low"

    for limit, name in TTL_MAP:
        if ttl <= limit:
            # Confidence is higher when TTL is close to the limit
            # (fewer hops = less degradation)
            hops_used = limit - ttl
            if hops_used <= 2:
                confidence = "High"
            elif hops_used <= 10:
                confidence = "Medium"
            else:
                confidence = "Low"
            return name, confidence

    return "Unknown (TTL > 255)", "Low"


# ── TCP Window Size fingerprinting ────────────────────────────────────────────
# Different OS kernels advertise different TCP receive window sizes by default.

WINDOW_MAP = {
    # Windows
    65535:  ("Windows",        "High"),
    8192:   ("Windows XP",     "High"),
    16384:  ("Windows",        "Medium"),
    32768:  ("Windows",        "Medium"),
    # Linux
    5840:   ("Linux 2.4/2.6",  "High"),
    14600:  ("Linux",          "High"),
    29200:  ("Linux 3.x+",     "High"),
    43690:  ("Linux",          "Medium"),
    # macOS / BSD
    65228:  ("macOS/FreeBSD",  "High"),
    4128:   ("Cisco IOS",      "High"),
    # Common generic
    1024:   ("Embedded/IoT",   "Medium"),
    2048:   ("Embedded/IoT",   "Medium"),
    4096:   ("Various",        "Low"),
}

def window_to_os(window: int) -> tuple[str, str]:
    """Return (os_guess, confidence) from TCP window size."""
    if window in WINDOW_MAP:
        return WINDOW_MAP[window]
    # Fuzzy match — find closest known value
    closest = min(WINDOW_MAP.keys(), key=lambda x: abs(x - window))
    if abs(closest - window) < 500:
        name, conf = WINDOW_MAP[closest]
        return name, "Low"
    return "Unknown", "Low"


# ── Combined fingerprinter ────────────────────────────────────────────────────

class OSFingerprinter:
    """
    Tracks per-IP OS guesses across the capture session.
    Combines TTL and window size for better accuracy.
    """

    def __init__(self):
        # ip -> best OSGuess seen so far
        self._guesses: dict[str, OSGuess] = {}

    def analyze(self, pkt, parsed: ParsedPacket) -> Optional[OSGuess]:
        """
        Analyse a packet for OS fingerprinting signals.
        Returns an OSGuess only when we see a new or improved result.
        Only looks at SYN and SYN-ACK packets (connection setup).
        """
        if not pkt.haslayer(IP) or not pkt.haslayer(TCP):
            return None

        ip_layer  = pkt[IP]
        tcp_layer = pkt[TCP]
        src_ip    = ip_layer.src
        ttl       = ip_layer.ttl
        window    = tcp_layer.window
        flags     = str(tcp_layer.flags)

        # Only fingerprint on SYN or SYN-ACK (cleanest signal)
        if "S" not in flags:
            return None

        ttl_os,    ttl_conf    = ttl_to_os(ttl)
        window_os, window_conf = window_to_os(window)

        # Combine signals — TTL takes priority, window refines
        if ttl_conf == "High" and window_conf == "High":
            # Both agree
            if ttl_os.split()[0] in window_os or window_os.split()[0] in ttl_os:
                os_name    = ttl_os
                confidence = "High"
            else:
                os_name    = f"{ttl_os} (TTL) / {window_os} (Win)"
                confidence = "Medium"
        elif ttl_conf == "High":
            os_name    = ttl_os
            confidence = ttl_conf
        elif window_conf == "High":
            os_name    = window_os
            confidence = window_conf
        else:
            os_name    = ttl_os
            confidence = "Low"

        evidence = f"TTL={ttl} -> {ttl_os} ({ttl_conf}) | Window={window} -> {window_os} ({window_conf})"

        guess = OSGuess(
            ip         = src_ip,
            os_name    = os_name,
            confidence = confidence,
            ttl        = ttl,
            window     = window,
            evidence   = evidence,
        )

        # Only return if this is a new IP or better confidence
        existing = self._guesses.get(src_ip)
        conf_rank = {"High": 3, "Medium": 2, "Low": 1}
        if not existing or conf_rank[confidence] >= conf_rank[existing.confidence]:
            self._guesses[src_ip] = guess
            return guess

        return None

    def get_all(self) -> dict:
        """Return all fingerprinted IPs."""
        return dict(self._guesses)
