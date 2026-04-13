"""
dashboard.py — Phase 4: Live Streamlit Dashboard
Run this in a SEPARATE terminal while sniffer.py is running:
    streamlit run dashboard.py

Opens automatically at http://localhost:8501
"""

import streamlit as st
import sqlite3
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import time
import os
from datetime import datetime

# ── Config ────────────────────────────────────────────────────────────────────
DB_PATH      = os.path.expanduser("~/packet_sniffer/captures.db")
REFRESH_SECS = 3   # auto-refresh interval

st.set_page_config(
    page_title = "Packet Sniffer Dashboard",
    page_icon  = "🛡️",
    layout     = "wide",
)

# ── Severity colors ───────────────────────────────────────────────────────────
SEV_COLOR = {
    "LOW":      "#FFA500",
    "MEDIUM":   "#FF8C00",
    "HIGH":     "#FF4444",
    "CRITICAL": "#CC0000",
}

PROTO_COLOR = {
    "TCP":    "#4472C4",
    "UDP":    "#70AD47",
    "ICMP":   "#FFC000",
    "ARP":    "#9E5EB8",
    "DNS":    "#00B0F0",
    "HTTP":   "#00B050",
    "HTTPS":  "#00B0A0",
    "SSH":    "#FF6699",
    "DHCP":   "#4BACC6",
    "Non-IP": "#A6A6A6",
}


# ── DB helpers ────────────────────────────────────────────────────────────────

def get_conn():
    if not os.path.exists(DB_PATH):
        return None
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def query(sql, params=()):
    conn = get_conn()
    if conn is None:
        return pd.DataFrame()
    try:
        df = pd.read_sql_query(sql, conn, params=params)
        conn.close()
        return df
    except Exception:
        return pd.DataFrame()


def scalar(sql, default=0):
    conn = get_conn()
    if conn is None:
        return default
    try:
        cur = conn.cursor()
        cur.execute(sql)
        result = cur.fetchone()
        conn.close()
        return result[0] if result and result[0] is not None else default
    except Exception:
        return default


# ── Header ────────────────────────────────────────────────────────────────────

st.markdown("""
<style>
    .metric-card {
        background: #1E1E2E;
        border-radius: 10px;
        padding: 15px 20px;
        border-left: 4px solid #4472C4;
    }
    .alert-critical { border-left: 4px solid #CC0000 !important; background: #2E1E1E !important; }
    .alert-high     { border-left: 4px solid #FF4444 !important; background: #2A1E1E !important; }
    .alert-medium   { border-left: 4px solid #FF8C00 !important; background: #2E2418 !important; }
    .stDataFrame { font-size: 13px; }
</style>
""", unsafe_allow_html=True)

st.title("🛡️ Packet Sniffer — Live Dashboard")
st.caption(f"Auto-refreshes every {REFRESH_SECS}s  |  DB: {DB_PATH}  |  {datetime.now().strftime('%H:%M:%S')}")

# Check DB exists
if not os.path.exists(DB_PATH):
    st.error("Database not found. Start the sniffer first: `sudo python3 sniffer.py -i eth0`")
    st.stop()

st.divider()

# ── Metric cards (top row) ────────────────────────────────────────────────────
total_packets = scalar("SELECT COUNT(*) FROM packets")
total_alerts  = scalar("SELECT COUNT(*) FROM alerts")
unique_ips    = scalar("SELECT COUNT(DISTINCT src_ip) FROM packets WHERE src_ip IS NOT NULL")
total_bytes   = scalar("SELECT SUM(size) FROM packets WHERE size IS NOT NULL")
critical      = scalar("SELECT COUNT(*) FROM alerts WHERE severity='CRITICAL'")
high_alerts   = scalar("SELECT COUNT(*) FROM alerts WHERE severity='HIGH'")

c1, c2, c3, c4, c5, c6 = st.columns(6)
c1.metric("Total Packets",  f"{total_packets:,}")
c2.metric("Total Bytes",    f"{total_bytes/1024:.1f} KB" if total_bytes else "0 KB")
c3.metric("Unique IPs",     unique_ips)
c4.metric("Total Alerts",   total_alerts)
c5.metric("CRITICAL",       critical,   delta=None if not critical else f"{critical} active",   delta_color="inverse")
c6.metric("HIGH",           high_alerts, delta=None if not high_alerts else f"{high_alerts} active", delta_color="inverse")

st.divider()

# ── Row 1: Protocol pie + Top talkers bar ─────────────────────────────────────
col1, col2 = st.columns(2)

with col1:
    st.subheader("Protocol Distribution")
    df_proto = query("SELECT protocol, COUNT(*) as count FROM packets GROUP BY protocol ORDER BY count DESC")
    if not df_proto.empty:
        colors = [PROTO_COLOR.get(p, "#888888") for p in df_proto["protocol"]]
        fig = px.pie(
            df_proto, values="count", names="protocol",
            color="protocol",
            color_discrete_map=PROTO_COLOR,
            hole=0.4,
        )
        fig.update_traces(textposition="inside", textinfo="percent+label")
        fig.update_layout(
            showlegend=True, height=350,
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="white"),
            margin=dict(t=20, b=20, l=20, r=20),
        )
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No packets captured yet.")

with col2:
    st.subheader("Top Talkers")
    df_talk = query("""
        SELECT src_ip, COUNT(*) as packets, SUM(size) as bytes
        FROM packets WHERE src_ip IS NOT NULL
        GROUP BY src_ip ORDER BY packets DESC LIMIT 10
    """)
    if not df_talk.empty:
        fig2 = px.bar(
            df_talk, x="packets", y="src_ip",
            orientation="h",
            color="packets",
            color_continuous_scale="Blues",
            labels={"src_ip": "Source IP", "packets": "Packet Count"},
            text="packets",
        )
        fig2.update_traces(textposition="outside")
        fig2.update_layout(
            height=350,
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="white"),
            coloraxis_showscale=False,
            yaxis=dict(autorange="reversed"),
            margin=dict(t=20, b=20, l=20, r=80),
        )
        st.plotly_chart(fig2, use_container_width=True)
    else:
        st.info("No talker data yet.")

st.divider()

# ── Row 2: Packets per second timeline ───────────────────────────────────────
st.subheader("Packets Per Second Timeline")
df_time = query("""
    SELECT
        strftime('%H:%M:%S', timestamp) as second,
        COUNT(*) as packets
    FROM packets
    GROUP BY second
    ORDER BY second DESC
    LIMIT 60
""")
if not df_time.empty:
    df_time = df_time.sort_values("second")
    fig3 = go.Figure()
    fig3.add_trace(go.Scatter(
        x=df_time["second"], y=df_time["packets"],
        mode="lines+markers",
        line=dict(color="#4472C4", width=2),
        marker=dict(size=4),
        fill="tozeroy",
        fillcolor="rgba(68,114,196,0.15)",
        name="packets/sec",
    ))
    fig3.update_layout(
        height=220,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="white"),
        xaxis=dict(showgrid=False, title=""),
        yaxis=dict(showgrid=True, gridcolor="#333", title="packets"),
        margin=dict(t=10, b=30, l=50, r=20),
    )
    st.plotly_chart(fig3, use_container_width=True)
else:
    st.info("Waiting for packet data...")

st.divider()

# ── Row 3: Alerts feed + DNS queries ─────────────────────────────────────────
col3, col4 = st.columns([3, 2])

with col3:
    st.subheader("🚨 Live Alerts Feed")
    df_alerts = query("""
        SELECT timestamp, severity, alert_type, src_ip, dst_ip, description, evidence
        FROM alerts ORDER BY timestamp DESC LIMIT 20
    """)
    if df_alerts.empty:
        st.success("No alerts fired — network looks clean.")
    else:
        for _, row in df_alerts.iterrows():
            sev   = row["severity"]
            color = SEV_COLOR.get(sev, "#888")
            ts    = str(row["timestamp"])[-8:]
            with st.container():
                st.markdown(f"""
                <div style="border-left: 4px solid {color}; padding: 8px 12px;
                            background: rgba(255,255,255,0.04); border-radius: 4px;
                            margin-bottom: 6px;">
                    <span style="color:{color}; font-weight:bold;">[{sev}]</span>
                    <span style="color:#CCC; font-size:13px;"> {row['alert_type']}</span>
                    <span style="color:#888; font-size:11px; float:right;">{ts}</span><br>
                    <span style="color:#EEE; font-size:12px;">{row['description']}</span><br>
                    <span style="color:#888; font-size:11px;">Evidence: {row['evidence']}</span>
                </div>
                """, unsafe_allow_html=True)

with col4:
    st.subheader("DNS Queries")
    df_dns = query("""
        SELECT dns_query, dns_type, COUNT(*) as count
        FROM packets WHERE dns_query IS NOT NULL
        GROUP BY dns_query, dns_type
        ORDER BY count DESC LIMIT 15
    """)
    if df_dns.empty:
        st.info("No DNS queries captured yet.")
    else:
        st.dataframe(
            df_dns,
            column_config={
                "dns_query": st.column_config.TextColumn("Domain", width="large"),
                "dns_type":  st.column_config.TextColumn("Type",   width="small"),
                "count":     st.column_config.NumberColumn("Count", width="small"),
            },
            hide_index=True,
            use_container_width=True,
            height=350,
        )

st.divider()

# ── Row 4: HTTP requests table ────────────────────────────────────────────────
st.subheader("HTTP Requests")
df_http = query("""
    SELECT timestamp, src_ip, dst_ip, http_method, http_host, http_url, http_status
    FROM packets WHERE http_method IS NOT NULL
    ORDER BY timestamp DESC LIMIT 20
""")
if df_http.empty:
    st.info("No HTTP traffic captured yet. Try: curl http://192.168.56.101")
else:
    df_http["timestamp"] = df_http["timestamp"].str[-8:]
    df_http.columns = ["Time", "Source", "Destination", "Method", "Host", "URL", "Status"]
    st.dataframe(
        df_http,
        column_config={
            "Method": st.column_config.TextColumn(width="small"),
            "Status": st.column_config.NumberColumn(width="small"),
        },
        hide_index=True,
        use_container_width=True,
    )

st.divider()

# ── Row 5: Recent packets raw table ──────────────────────────────────────────
with st.expander("Recent Packets (raw view)", expanded=False):
    df_raw = query("""
        SELECT timestamp, protocol, src_ip, dst_ip, src_port, dst_port, size, tcp_flags
        FROM packets ORDER BY id DESC LIMIT 50
    """)
    if not df_raw.empty:
        df_raw["timestamp"] = df_raw["timestamp"].str[-8:]
        st.dataframe(df_raw, hide_index=True, use_container_width=True)

# ── Auto refresh ──────────────────────────────────────────────────────────────
st.caption(f"Last updated: {datetime.now().strftime('%H:%M:%S')}  |  Next refresh in {REFRESH_SECS}s")
time.sleep(REFRESH_SECS)
st.rerun()
