# 🛡️ Packet Sniffer & Traffic Analyzer

A full-featured **Network Intrusion Detection System (NIDS)** built from scratch in Python using Scapy. Captures live network traffic, decodes all major protocols, logs everything to SQLite, detects threats in real time, and displays a live web dashboard.

> Built on Kali Linux as a hands-on cybersecurity learning project across 5 progressive phases.

---

## 📸 Screenshots

| Live Terminal Capture | Web Dashboard |
|---|---|
| `[Insert: sniffer terminal screenshot]` | `[Insert: dashboard screenshot]` |

| Threat Alerts | Credential Detection |
|---|---|
| `[Insert: alerts table screenshot]` | `[Insert: FTP cred capture screenshot]` |

---

## 🚀 Features

### Phase 1 — Live Packet Capture
- Captures all traffic on any network interface in real time
- Decodes Ethernet, IP, TCP, UDP, ICMP, ARP, DNS, HTTP layers
- Color-coded live terminal table using Rich
- BPF filter support (`tcp port 80`, `host 192.168.1.1`, etc.)

### Phase 2 — Database Logging + Deep Parsing
- Stores every captured packet in SQLite (`captures.db`)
- Deep HTTP parsing — extracts method, host, URL, status code
- DNS query extraction — domain names, record types
- Session report with `--report` flag

### Phase 3 — Threat Detection Engine
- **Port Scan Detection** — 10+ unique ports in 5 seconds → `HIGH` alert
- **ARP Spoofing Detection** — two MACs claiming same IP → `CRITICAL` alert
- **ICMP Flood Detection** — 20+ pings/second → `MEDIUM` alert
- **DNS Tunneling Detection** — 50+ char subdomains → `MEDIUM` alert

### Phase 4 — Live Web Dashboard
- Real-time Streamlit dashboard at `http://localhost:8501`
- Protocol distribution pie chart
- Top talkers bar chart
- Packets-per-second timeline
- Live alerts feed with severity color coding
- DNS queries table + HTTP requests table

### Phase 5 — Advanced Intelligence
- **Passive OS Fingerprinting** — TTL + TCP window size analysis
- **Cleartext Credential Detection** — FTP, Telnet, HTTP Basic Auth
- **GeoIP Lookup** — country, city, ISP via ip-api.com (cached)

---

## 🗂️ Project Structure

```
packet_sniffer/
├── sniffer.py        ← Main entry point (CLI, capture loop, reports)
├── parser.py         ← Protocol dissection (ParsedPacket dataclass)
├── display.py        ← Rich terminal UI (live table, colors)
├── database.py       ← SQLite logging and query helpers
├── http_parser.py    ← Deep HTTP request/response parsing
├── detector.py       ← Threat detection engine (4 detectors)
├── dashboard.py      ← Streamlit web dashboard
├── geoip.py          ← IP geolocation (ip-api.com + local cache)
├── fingerprint.py    ← Passive OS fingerprinting
├── creds.py          ← Cleartext credential detection
├── captures.db       ← Auto-created SQLite database
└── geoip_cache.json  ← Auto-created GeoIP cache
```

---

## 🖥️ Lab Setup

| VM | OS | IP | Role |
|---|---|---|---|
| Kali Linux 2024 | Debian | 192.168.56.102 | Sniffer machine |
| Metasploitable2 | Ubuntu 8.04 | 192.168.56.101 | Vulnerable target |
| Ubuntu Server | Ubuntu 22.04 | 192.168.56.103 | Additional target |

**Network:** VirtualBox Host-Only Adapter (`vboxnet0`) — isolated private lab, no internet required.

---

## ⚙️ Installation

### Prerequisites
- Kali Linux (or any Debian-based Linux)
- Python 3.10+
- VirtualBox with Host-Only network

### Step 1 — Clone the project
```bash
git clone https://github.com/yourusername/packet-sniffer.git
cd packet-sniffer
```

### Step 2 — Install dependencies
```bash
pip install scapy rich streamlit plotly pandas --break-system-packages
```

### Step 3 — Verify installation
```bash
python3 -c "import scapy; print('Scapy OK')"
python3 -c "import rich; print('Rich OK')"
python3 -c "import streamlit; print('Streamlit OK')"
```

---

## ▶️ Usage

### Basic live capture
```bash
sudo python3 sniffer.py -i eth0
```

### With BPF filter (HTTP only)
```bash
sudo python3 sniffer.py -i eth0 -f "tcp port 80"
```

### Capture fixed number of packets
```bash
sudo python3 sniffer.py -i eth0 -c 100
```

### View database report (no capture needed)
```bash
python3 sniffer.py --report
```

### Start live dashboard (run alongside sniffer)
```bash
# Terminal 1
sudo python3 sniffer.py -i eth0

# Terminal 2
streamlit run dashboard.py

# Open Firefox → http://localhost:8501
```

---

## 🧪 Testing the Detectors

Run the sniffer first in Terminal 1, then run these in Terminal 2:

### Test 1 — Port Scan Detection
```bash
sudo nmap -sS 192.168.56.101
```
Expected alert:
```
[!] HIGH — PORT_SCAN  Port scan detected from 192.168.56.102
    Evidence: 15 unique ports hit in 5s
```

### Test 2 — ICMP Flood Detection
```bash
sudo ping -f 192.168.56.101
# Or without sudo:
ping -i 0.001 192.168.56.101
```
Expected alert:
```
[!] MEDIUM — ICMP_FLOOD  ICMP flood from 192.168.56.102
    Evidence: 25 Echo Requests in 1s
```

### Test 3 — ARP Spoofing Detection
```bash
sudo python3 -c "
from scapy.all import *
send(ARP(op=2, pdst='192.168.56.101', psrc='192.168.56.101', hwsrc='aa:bb:cc:dd:ee:ff'))
"
```
Expected alert:
```
[!] CRITICAL — ARP_SPOOF  ARP spoofing detected!
    Evidence: Known MAC: 08:00:27:... | New MAC: aa:bb:cc:dd:ee:ff
```

### Test 4 — DNS Tunneling Detection
```bash
sudo python3 -c "
from scapy.all import *
q = 'aaaaabbbbbcccccdddddeeeeefffff1234567890abcdef.google.com'
send(IP(dst='192.168.56.101')/UDP(dport=53)/DNS(rd=1, qd=DNSQR(qname=q)))
"
```
Expected alert:
```
[!] MEDIUM — DNS_TUNNEL_LONG  Suspiciously long DNS subdomain
    Evidence: Query length = 56 chars
```

### Test 5 — Cleartext Credential Detection (FTP)
```bash
ftp 192.168.56.101
# Name: msfadmin
# Password: msfadmin
```
Expected in Terminal 1:
```
[CRED] FTP  192.168.56.102 -> 192.168.56.101  USERNAME: msfadmin
[CRED] FTP  192.168.56.102 -> 192.168.56.101  PASSWORD: msfadmin
```

---

## 🗄️ Database Queries

```bash
# Open database
sqlite3 captures.db

# Total packets
SELECT COUNT(*) FROM packets;

# Protocol breakdown
SELECT protocol, COUNT(*) as count
FROM packets GROUP BY protocol ORDER BY count DESC;

# Top talkers
SELECT src_ip, COUNT(*) as packets, SUM(size) as bytes
FROM packets GROUP BY src_ip ORDER BY packets DESC LIMIT 10;

# All alerts
SELECT * FROM alerts ORDER BY timestamp DESC;

# HTTP requests
SELECT timestamp, http_method, http_host, http_url, http_status
FROM packets WHERE http_method IS NOT NULL;

# DNS queries
SELECT dns_query, dns_type, COUNT(*) as count
FROM packets WHERE dns_query IS NOT NULL
GROUP BY dns_query ORDER BY count DESC;

# Exit
.quit
```

---

## 🔬 How It Works

### Packet Flow
```
Network Interface (promiscuous mode)
        │
        ▼
   sniffer.py (Scapy sniff() loop)
        │
        ├──► parser.py       → Decode all protocol layers
        ├──► http_parser.py  → Extract HTTP method/host/URL
        ├──► detector.py     → Check 4 threat signatures
        ├──► fingerprint.py  → Guess OS from TTL + window
        ├──► creds.py        → Find cleartext credentials
        ├──► geoip.py        → Map IP to country/city
        ├──► display.py      → Update Rich terminal table
        └──► database.py     → Log to SQLite
                    │
              dashboard.py   → Read SQLite every 3s
              http://localhost:8501
```

### OS Fingerprinting Logic
| TTL Observed | Likely OS |
|---|---|
| ≤ 64 | Linux / macOS / Android |
| ≤ 128 | Windows (XP/7/8/10/11) |
| ≤ 200 | Older Linux / Metasploitable |
| ≤ 255 | Cisco IOS / Solaris / FreeBSD |

### Threat Detection Thresholds
| Detector | Threshold | Severity |
|---|---|---|
| Port Scan | 10 unique ports in 5 seconds (SYN only) | HIGH |
| ARP Spoof | 2 MACs claiming same IP | CRITICAL |
| ICMP Flood | 20 Echo Requests per second | MEDIUM |
| DNS Tunnel | Subdomain ≥ 50 chars OR 15 queries/5s | MEDIUM |

---

## ⚡ CLI Reference

```
usage: sniffer.py [-h] [-i INTERFACE] [-f BPF] [-c COUNT] [--report]

options:
  -i INTERFACE   Network interface (e.g. eth0, wlan0)
  -f BPF         BPF filter string (e.g. "tcp port 80")
  -c COUNT       Number of packets to capture (0 = unlimited)
  --report       Show database summary report and exit
```

---

## 🚨 Common Errors & Fixes

| Error | Cause | Fix |
|---|---|---|
| `PermissionError: Operation not permitted` | Raw sockets need root | Add `sudo` before command |
| `sqlite3.OperationalError: unable to open database file` | Path issue with sudo | Always `cd ~/packet_sniffer` before running |
| `SSH: no matching host key type` | Metasploitable2 uses legacy keys | Add `-oHostKeyAlgorithms=+ssh-rsa` flag |
| `No packets captured` | Wrong interface selected | Run `ip a` to find correct interface name |
| `ping: cannot flood` | Flood ping needs root | Use `sudo ping -f` or `ping -i 0.001` |

---

## 📊 Results

From testing against Metasploitable2:

```
Total Packets Captured : 920+
Total Data Volume      : 107.7 KB
Unique IPs             : 3
Protocols Identified   : 15+
Alerts Fired           : 8
  ├── PORT_SCAN   (HIGH)     × 4
  ├── ARP_SPOOF   (CRITICAL) × 2
  └── DNS_TUNNEL  (MEDIUM)   × 2
Credentials Captured   : 4 (FTP + HTTP Basic Auth)
```

---

## 🔮 Future Enhancements

- [ ] Auto firewall block on port scan (`iptables` integration)
- [ ] ML anomaly detection (Isolation Forest / Autoencoder)
- [ ] TLS SNI inspection (reveal HTTPS domains without decryption)
- [ ] Email/Slack alerting for CRITICAL alerts
- [ ] CVE correlation for discovered open ports
- [ ] Multi-interface distributed sensor architecture
- [ ] PCAP export (`--export capture.pcap`)

---

## 🎓 Skills Demonstrated

| Skill | Details |
|---|---|
| TCP/IP Stack | Layer-by-layer protocol decoding from raw bytes |
| Threat Detection | Stateful sliding-window algorithms |
| Python Networking | Scapy, raw sockets, promiscuous mode |
| Database | SQLite schema design, CRUD, analytical queries |
| Web Dashboard | Streamlit + Plotly real-time data visualization |
| Security Concepts | ARP poisoning, DNS tunneling, port scanning, MITM |

---

## 📚 References

- [Scapy Documentation](https://scapy.readthedocs.io)
- [Streamlit Documentation](https://docs.streamlit.io)
- [RFC 791 — IP Protocol](https://www.rfc-editor.org/rfc/rfc791)
- [RFC 793 — TCP Protocol](https://www.rfc-editor.org/rfc/rfc793)
- [RFC 826 — ARP Protocol](https://www.rfc-editor.org/rfc/rfc826)
- [Nmap Reference Guide](https://nmap.org/book/man.html)
- [Metasploitable2 Documentation](https://docs.rapid7.com/metasploit/metasploitable-2)

---

## ⚠️ Legal Disclaimer

This tool is developed strictly for **educational purposes** and **authorized security testing** only. Only use this on networks you own or have explicit written permission to test. Unauthorized packet capture is illegal in most jurisdictions. The author takes no responsibility for misuse.

---

## 👤 Author

**Srinu**
Cybersecurity Learner | Kali Linux | Python | April 2026

---

## 📄 License

This project is for educational use only. Not licensed for commercial deployment.
