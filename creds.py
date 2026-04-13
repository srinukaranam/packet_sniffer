"""
creds.py — Phase 5: Cleartext Credential Detection
Detects passwords and usernames transmitted in plaintext over:
  - FTP  (port 21)  — USER / PASS commands
  - Telnet (port 23) — login prompts and typed passwords
  - HTTP Basic Auth  — Authorization: Basic base64encoded
  - SMTP AUTH        — AUTH LOGIN / AUTH PLAIN
  - POP3             — USER / PASS commands
  - IMAP             — LOGIN command

WARNING: Only use this on networks you own or have permission to test.
This module is for educational purposes and security auditing.
"""

import base64
import re
from dataclasses import dataclass
from typing import Optional
from scapy.layers.inet import TCP
from scapy.packet import Raw


@dataclass
class CredentialFind:
    protocol:  str
    src_ip:    str
    dst_ip:    str
    src_port:  int
    dst_port:  int
    cred_type: str        # USERNAME / PASSWORD / AUTH_PAIR
    value:     str        # The actual credential found
    raw_line:  str        # Original line from packet payload
    severity:  str = "CRITICAL"


# ── Protocol port mapping ─────────────────────────────────────────────────────
CLEARTEXT_PORTS = {
    21:  "FTP",
    23:  "Telnet",
    25:  "SMTP",
    110: "POP3",
    143: "IMAP",
    80:  "HTTP",
    8080:"HTTP",
}

# ── Regex patterns for each protocol ─────────────────────────────────────────
PATTERNS = {
    # FTP: USER srinu\r\n  or  PASS secret\r\n
    "FTP_USER": re.compile(r"^USER\s+(\S+)", re.IGNORECASE),
    "FTP_PASS": re.compile(r"^PASS\s+(\S+)", re.IGNORECASE),

    # POP3: same as FTP
    "POP3_USER": re.compile(r"^USER\s+(\S+)", re.IGNORECASE),
    "POP3_PASS": re.compile(r"^PASS\s+(\S+)", re.IGNORECASE),

    # SMTP AUTH PLAIN / AUTH LOGIN
    "SMTP_AUTH": re.compile(r"^AUTH\s+(PLAIN|LOGIN)\s*(.*)$", re.IGNORECASE),

    # HTTP Basic Auth header: Authorization: Basic dXNlcjpwYXNz
    "HTTP_BASIC": re.compile(r"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)", re.IGNORECASE),

    # HTTP form fields (GET or POST with password param)
    "HTTP_FORM": re.compile(r"(?:password|passwd|pwd|pass)=([^&\s]+)", re.IGNORECASE),

    # IMAP: A001 LOGIN username password
    "IMAP_LOGIN": re.compile(r"LOGIN\s+(\S+)\s+(\S+)", re.IGNORECASE),

    # Telnet — common login prompt responses
    "TELNET_LOGIN": re.compile(r"^(?:login|username):\s*(\S+)", re.IGNORECASE),
    "TELNET_PASS":  re.compile(r"^password:\s*(\S+)", re.IGNORECASE),
}


class CredentialDetector:
    """
    Inspects TCP packet payloads for cleartext credentials.
    Call .analyze(pkt, parsed) for every packet.
    Returns list of CredentialFind objects.
    """

    def analyze(self, pkt, parsed) -> list[CredentialFind]:
        """Main entry — returns list of credential finds (usually empty)."""
        results = []

        if not pkt.haslayer(TCP) or not pkt.haslayer(Raw):
            return results

        tcp    = pkt[TCP]
        sport  = tcp.sport
        dport  = tcp.dport
        src_ip = parsed.src_ip or ""
        dst_ip = parsed.dst_ip or ""

        # Determine protocol from port
        proto = CLEARTEXT_PORTS.get(dport) or CLEARTEXT_PORTS.get(sport)
        if not proto:
            return results

        # Decode payload safely
        try:
            payload = pkt[Raw].load.decode("utf-8", errors="ignore")
        except Exception:
            return results

        # Check each line of the payload
        for line in payload.splitlines():
            line = line.strip()
            if not line:
                continue

            finds = self._check_line(line, proto, src_ip, dst_ip, sport, dport)
            results.extend(finds)

        return results

    def _check_line(self, line: str, proto: str, src_ip: str, dst_ip: str,
                    sport: int, dport: int) -> list[CredentialFind]:
        results = []

        if proto == "FTP" or proto == "POP3":
            m = PATTERNS["FTP_USER"].match(line)
            if m:
                results.append(CredentialFind(
                    protocol=proto, src_ip=src_ip, dst_ip=dst_ip,
                    src_port=sport, dst_port=dport,
                    cred_type="USERNAME", value=m.group(1), raw_line=line
                ))
            m = PATTERNS["FTP_PASS"].match(line)
            if m:
                results.append(CredentialFind(
                    protocol=proto, src_ip=src_ip, dst_ip=dst_ip,
                    src_port=sport, dst_port=dport,
                    cred_type="PASSWORD", value=m.group(1), raw_line=line
                ))

        if proto == "SMTP":
            m = PATTERNS["SMTP_AUTH"].match(line)
            if m:
                method  = m.group(1).upper()
                encoded = m.group(2).strip()
                decoded = self._decode_smtp_auth(method, encoded)
                results.append(CredentialFind(
                    protocol="SMTP", src_ip=src_ip, dst_ip=dst_ip,
                    src_port=sport, dst_port=dport,
                    cred_type="AUTH_PAIR", value=decoded, raw_line=line
                ))

        if proto == "HTTP":
            m = PATTERNS["HTTP_BASIC"].search(line)
            if m:
                decoded = self._decode_basic_auth(m.group(1))
                results.append(CredentialFind(
                    protocol="HTTP", src_ip=src_ip, dst_ip=dst_ip,
                    src_port=sport, dst_port=dport,
                    cred_type="AUTH_PAIR", value=decoded, raw_line=line[:80]
                ))
            m = PATTERNS["HTTP_FORM"].search(line)
            if m:
                results.append(CredentialFind(
                    protocol="HTTP", src_ip=src_ip, dst_ip=dst_ip,
                    src_port=sport, dst_port=dport,
                    cred_type="PASSWORD", value=m.group(1)[:40], raw_line=line[:80]
                ))

        if proto == "IMAP":
            m = PATTERNS["IMAP_LOGIN"].search(line)
            if m:
                results.append(CredentialFind(
                    protocol="IMAP", src_ip=src_ip, dst_ip=dst_ip,
                    src_port=sport, dst_port=dport,
                    cred_type="AUTH_PAIR",
                    value=f"{m.group(1)} / {m.group(2)}", raw_line=line
                ))

        if proto == "Telnet":
            for pat_name in ("TELNET_LOGIN", "TELNET_PASS"):
                m = PATTERNS[pat_name].match(line)
                if m:
                    ctype = "USERNAME" if "LOGIN" in pat_name else "PASSWORD"
                    results.append(CredentialFind(
                        protocol="Telnet", src_ip=src_ip, dst_ip=dst_ip,
                        src_port=sport, dst_port=dport,
                        cred_type=ctype, value=m.group(1), raw_line=line
                    ))

        return results

    def _decode_basic_auth(self, encoded: str) -> str:
        """Decode HTTP Basic Auth base64 string to user:pass."""
        try:
            decoded = base64.b64decode(encoded + "==").decode("utf-8", errors="ignore")
            return decoded  # format: "username:password"
        except Exception:
            return encoded

    def _decode_smtp_auth(self, method: str, encoded: str) -> str:
        """Decode SMTP AUTH PLAIN base64 to readable form."""
        if method == "PLAIN" and encoded:
            try:
                raw = base64.b64decode(encoded + "==").decode("utf-8", errors="ignore")
                parts = raw.split("\x00")
                parts = [p for p in parts if p]
                if len(parts) >= 2:
                    return f"{parts[0]} / {parts[1]}"
                return raw
            except Exception:
                return encoded
        return f"[{method}] {encoded}"
