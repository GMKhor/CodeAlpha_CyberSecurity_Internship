# Network Security Monitoring Dashboard v2.0

A Python/Tkinter project that passively displays packet metadata for a device or network you own or are authorized to monitor.

## Features
- IPv4 and IPv6 packet metadata
- Source and destination IP addresses
- TCP, UDP, ICMP and other protocol classification
- Source/destination ports when available
- Packet size and payload byte count (payload content is not collected)
- Rolling packets-per-second estimate over the last 5 seconds
- Protocol distribution chart
- Per-source traffic threshold alerts with a 30-second cooldown
- CSV export
- Bounded history (up to 5,000 records) and recent GUI table (250 rows)

## Requirements
- Python 3.10+
- Scapy
- Tkinter (usually included with standard Python installations)
- Npcap on Windows, or libpcap on Linux/macOS

## Install
```bash
python -m pip install -r requirements.txt
```

On Windows, install Npcap from its official website if Scapy cannot capture packets. On Linux/macOS, packet capture may require elevated privileges and libpcap.

## Run
```bash
python security_dashboard_v2.py
```

Start monitoring from the application window. Use **Stop Monitoring** before closing if you want to end the capture cleanly. Use **Export CSV** to save the retained packet metadata.

## Notes and limitations
- Use only on your own device/network or where you have explicit permission.
- This tool is a learning/monitoring project, not a full intrusion detection system.
- A high-traffic alert is a simple packet-count heuristic. It does not prove malicious activity.
- The PPS value is a rolling estimate over the most recent five seconds.
- The application stores at most 5,000 packet records in memory; older records are discarded.
- Payload contents are intentionally not captured or displayed to reduce exposure of private data.
- Packet capture availability depends on the operating system, capture driver and permissions.
