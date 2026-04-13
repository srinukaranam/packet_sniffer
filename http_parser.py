"""
http_parser.py — Phase 2: Deep HTTP packet parsing
Extracts method, host, URL, status codes from raw TCP payloads.
"""

from scapy.layers.inet import TCP
from scapy.packet import Raw


def parse_http(pkt) -> dict | None:
    """
    Try to extract HTTP information from a TCP packet.
    Returns a dict with keys: method, host, url, status
    or None if the packet is not HTTP.
    """
    # Only look at packets with a raw payload on port 80 or 8080
    if not pkt.haslayer(Raw):
        return None

    tcp = pkt.getlayer(TCP)
    if tcp is None:
        return None

    # Only check HTTP ports
    if tcp.dport not in (80, 8080, 8000) and tcp.sport not in (80, 8080, 8000):
        return None

    try:
        payload = pkt[Raw].load.decode("utf-8", errors="ignore")
    except Exception:
        return None

    if not payload:
        return None

    result = {}

    # ── HTTP Request parsing ──────────────────────────────────────
    # Looks like: "GET /index.html HTTP/1.1\r\nHost: example.com\r\n..."
    http_methods = ["GET", "POST", "PUT", "DELETE", "HEAD",
                    "OPTIONS", "PATCH", "CONNECT", "TRACE"]

    first_line = payload.split("\r\n")[0]
    parts = first_line.split(" ")

    if len(parts) >= 2 and parts[0] in http_methods:
        result["method"] = parts[0]
        result["url"]    = parts[1] if len(parts) > 1 else "/"

        # Extract Host header
        for line in payload.split("\r\n"):
            if line.lower().startswith("host:"):
                result["host"] = line.split(":", 1)[1].strip()
                break

        # Extract User-Agent (bonus info)
        for line in payload.split("\r\n"):
            if line.lower().startswith("user-agent:"):
                result["user_agent"] = line.split(":", 1)[1].strip()[:80]
                break

        return result

    # ── HTTP Response parsing ─────────────────────────────────────
    # Looks like: "HTTP/1.1 200 OK\r\n..."
    if payload.startswith("HTTP/"):
        try:
            status_part = first_line.split(" ")
            if len(status_part) >= 2:
                result["method"] = "RESPONSE"
                result["status"] = int(status_part[1])
                result["url"]    = " ".join(status_part[2:])  # status text
                return result
        except (ValueError, IndexError):
            pass

    return None


def http_info_string(http: dict) -> str:
    """Format HTTP info for display in the terminal table."""
    if not http:
        return ""

    if http.get("method") == "RESPONSE":
        status = http.get("status", "?")
        text   = http.get("url", "")
        return f"HTTP {status} {text}"

    method = http.get("method", "?")
    host   = http.get("host", "")
    url    = http.get("url", "/")
    return f"{method} {host}{url}"
