"""
database.py — Phase 2: SQLite packet logger
Creates and manages the database where every captured packet is stored.
"""

import sqlite3
import os
from datetime import datetime
from parser import ParsedPacket

DB_PATH = "captures.db"


def get_connection() -> sqlite3.Connection:
    """Return a connection to the SQLite database."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row  # lets us access columns by name
    return conn


def init_db():
    """
    Create all tables if they don't exist yet.
    Called once at sniffer startup.
    """
    conn = get_connection()
    c = conn.cursor()

    # Main packets table — stores every captured packet
    c.execute("""
        CREATE TABLE IF NOT EXISTS packets (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT NOT NULL,
            protocol    TEXT,
            src_ip      TEXT,
            dst_ip      TEXT,
            src_mac     TEXT,
            dst_mac     TEXT,
            src_port    INTEGER,
            dst_port    INTEGER,
            service     TEXT,
            ttl         INTEGER,
            size        INTEGER,
            tcp_flags   TEXT,
            icmp_type   INTEGER,
            icmp_code   INTEGER,
            arp_op      TEXT,
            dns_query   TEXT,
            dns_type    TEXT,
            http_method TEXT,
            http_host   TEXT,
            http_url    TEXT,
            http_status INTEGER,
            raw_info    TEXT
        )
    """)

    # Alerts table — populated in Phase 3
    c.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT NOT NULL,
            alert_type  TEXT NOT NULL,
            severity    TEXT NOT NULL,
            src_ip      TEXT,
            dst_ip      TEXT,
            description TEXT,
            evidence    TEXT
        )
    """)

    # Sessions table — tracks conversations between two IPs
    c.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            start_time  TEXT NOT NULL,
            end_time    TEXT,
            src_ip      TEXT,
            dst_ip      TEXT,
            src_port    INTEGER,
            dst_port    INTEGER,
            protocol    TEXT,
            packet_count INTEGER DEFAULT 0,
            total_bytes  INTEGER DEFAULT 0
        )
    """)

    conn.commit()
    conn.close()
    print(f"[DB] Database ready at {DB_PATH}")


def log_packet(pkt: ParsedPacket, http_info: dict = None):
    """
    Insert one parsed packet into the database.
    http_info is an optional dict with keys: method, host, url, status
    """
    conn = get_connection()
    c = conn.cursor()

    ts = datetime.fromtimestamp(pkt.timestamp).strftime("%Y-%m-%d %H:%M:%S")

    http_method = http_host = http_url = None
    http_status = None
    if http_info:
        http_method = http_info.get("method")
        http_host   = http_info.get("host")
        http_url    = http_info.get("url")
        http_status = http_info.get("status")

    c.execute("""
        INSERT INTO packets (
            timestamp, protocol, src_ip, dst_ip, src_mac, dst_mac,
            src_port, dst_port, service, ttl, size, tcp_flags,
            icmp_type, icmp_code, arp_op, dns_query, dns_type,
            http_method, http_host, http_url, http_status
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    """, (
        ts,
        pkt.protocol,
        pkt.src_ip,   pkt.dst_ip,
        pkt.src_mac,  pkt.dst_mac,
        pkt.src_port, pkt.dst_port,
        pkt.service,  pkt.ttl,
        pkt.size,     pkt.tcp_flags,
        pkt.icmp_type, pkt.icmp_code,
        pkt.arp_op,
        pkt.dns_query, pkt.dns_type,
        http_method, http_host, http_url, http_status,
    ))

    conn.commit()
    conn.close()


def log_alert(alert_type: str, severity: str, src_ip: str = None,
              dst_ip: str = None, description: str = None, evidence: str = None):
    """Insert an alert into the alerts table. Used in Phase 3."""
    conn = get_connection()
    c = conn.cursor()
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    c.execute("""
        INSERT INTO alerts (timestamp, alert_type, severity, src_ip, dst_ip, description, evidence)
        VALUES (?,?,?,?,?,?,?)
    """, (ts, alert_type, severity, src_ip, dst_ip, description, evidence))
    conn.commit()
    conn.close()


# ── Query helpers ─────────────────────────────────────────────────────────────

def get_protocol_stats() -> dict:
    """Return count of packets per protocol."""
    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT protocol, COUNT(*) as cnt FROM packets GROUP BY protocol ORDER BY cnt DESC")
    rows = c.fetchall()
    conn.close()
    return {row["protocol"]: row["cnt"] for row in rows}


def get_top_talkers(limit: int = 10) -> list:
    """Return IPs with highest packet count."""
    conn = get_connection()
    c = conn.cursor()
    c.execute("""
        SELECT src_ip, COUNT(*) as cnt, SUM(size) as total_bytes
        FROM packets
        WHERE src_ip IS NOT NULL
        GROUP BY src_ip
        ORDER BY cnt DESC
        LIMIT ?
    """, (limit,))
    rows = c.fetchall()
    conn.close()
    return [dict(row) for row in rows]


def get_dns_queries(limit: int = 20) -> list:
    """Return all unique DNS queries captured."""
    conn = get_connection()
    c = conn.cursor()
    c.execute("""
        SELECT dns_query, dns_type, COUNT(*) as cnt
        FROM packets
        WHERE dns_query IS NOT NULL
        GROUP BY dns_query, dns_type
        ORDER BY cnt DESC
        LIMIT ?
    """, (limit,))
    rows = c.fetchall()
    conn.close()
    return [dict(row) for row in rows]


def get_http_requests(limit: int = 20) -> list:
    """Return all captured HTTP requests."""
    conn = get_connection()
    c = conn.cursor()
    c.execute("""
        SELECT timestamp, src_ip, dst_ip, http_method, http_host, http_url, http_status
        FROM packets
        WHERE http_method IS NOT NULL
        ORDER BY timestamp DESC
        LIMIT ?
    """, (limit,))
    rows = c.fetchall()
    conn.close()
    return [dict(row) for row in rows]


def get_recent_packets(limit: int = 50) -> list:
    """Return the most recent packets."""
    conn = get_connection()
    c = conn.cursor()
    c.execute("""
        SELECT * FROM packets ORDER BY id DESC LIMIT ?
    """, (limit,))
    rows = c.fetchall()
    conn.close()
    return [dict(row) for row in rows]


def get_alerts() -> list:
    """Return all alerts."""
    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT * FROM alerts ORDER BY timestamp DESC")
    rows = c.fetchall()
    conn.close()
    return [dict(row) for row in rows]
