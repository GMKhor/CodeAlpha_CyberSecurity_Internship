
import csv
from collections import Counter, defaultdict
from datetime import datetime

# Analysis thresholds (adjustable)
HIGH_PACKET_THRESHOLD = 100
MANY_PORTS_THRESHOLD = 20

filename = "network_report.csv"

packets = []

try:
    with open(filename, "r", newline="") as file:

        reader = csv.DictReader(file)

        for row in reader:
            packets.append(row)

except FileNotFoundError:
    print("Error: network_report.csv not found!")
    raise SystemExit

if not packets:
    print("No packet data available.")
    raise SystemExit


# Statistics
protocols = Counter()
source_ips = Counter()
destination_ips = Counter()
destination_ports = Counter()

destination_traffic = Counter()
source_ports_used = defaultdict(set)

total_bytes = 0

for packet in packets:

    source = packet["Source IP"]
    destination = packet["Destination IP"]
    protocol = packet["Protocol"]

    source_port = packet["Source Port"]
    destination_port = packet["Destination Port"]

    size = int(packet["Size"])

    protocols[protocol] += 1
    source_ips[source] += 1
    destination_ips[destination] += 1

    destination_ports[destination_port] += 1

    destination_traffic[destination] += 1

    source_ports_used[source].add(destination_port)

    total_bytes += size


# Dashboard
print("\n" + "=" * 55)
print("       NETWORK TRAFFIC ANALYSIS REPORT")
print("=" * 55)

print("\n[GENERAL STATISTICS]")

print("Total Packets:", len(packets))
print("Total Traffic:", total_bytes, "bytes")

print("\n[PROTOCOL ANALYSIS]")

for protocol, count in protocols.most_common():

    percentage = count / len(packets) * 100

    print(
        f"{protocol}: {count} packets "
        f"({percentage:.2f}%)"
    )


print("\n[TOP SOURCE IP ADDRESSES]")

for ip, count in source_ips.most_common(10):

    print(ip, ":", count, "packets")


print("\n[TOP DESTINATION IP ADDRESSES]")

for ip, count in destination_ips.most_common(10):

    print(ip, ":", count, "packets")


print("\n[DESTINATION PORT ANALYSIS]")

for port, count in destination_ports.most_common(10):

    print("Port", port, ":", count, "packets")


# Pattern analysis
print("\n[TRAFFIC PATTERN REVIEW]")

review_findings = []

for ip, count in destination_traffic.items():

    if count > HIGH_PACKET_THRESHOLD:

        review_findings.append(
            f"High packet volume to destination {ip}: {count}"
        )


for ip, ports in source_ports_used.items():

    if len(ports) > MANY_PORTS_THRESHOLD:

        review_findings.append(
            f"Many destination ports used by {ip}: {len(ports)}"
        )


if review_findings:

    for finding in review_findings:

        print("[REVIEW]", finding)

else:

    print("No configured traffic thresholds exceeded.")


# Save report
report_name = "traffic_analysis_report.txt"

with open(report_name, "w") as report:

    report.write("NETWORK TRAFFIC ANALYSIS REPORT\n")
    report.write("=" * 45 + "\n")

    report.write(
        f"Total Packets: {len(packets)}\n"
    )

    report.write(
        f"Total Traffic: {total_bytes} bytes\n"
    )

    report.write("\nPROTOCOL STATISTICS\n")

    for protocol, count in protocols.most_common():

        report.write(f"{protocol}: {count}\n")

    report.write("\nTOP DESTINATION IPs\n")

    for ip, count in destination_ips.most_common(10):

        report.write(f"{ip}: {count}\n")

    report.write("\nDESTINATION PORTS\n")

    for port, count in destination_ports.most_common(10):

        report.write(f"{port}: {count}\n")

    report.write("\nTRAFFIC REVIEW FINDINGS\n")

    if review_findings:

        for finding in review_findings:
            report.write(f"[REVIEW] {finding}\n")

    else:

        report.write("No configured thresholds exceeded.\n")


print("\n" + "=" * 55)
print("Analysis completed successfully!")
print("Report saved:", report_name)
print("=" * 55)
