
from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from datetime import datetime

# Packet counter
packet_count = 0


def analyze_packet(packet):

    global packet_count
    packet_count += 1

    print("\n" + "=" * 55)
    print(f"PACKET NUMBER: {packet_count}")
    print("TIME:", datetime.now().strftime("%H:%M:%S"))

    # Check IP layer
    if IP in packet:

        ip_layer = packet[IP]

        print("\n[IP INFORMATION]")
        print("Source IP:", ip_layer.src)
        print("Destination IP:", ip_layer.dst)
        print("TTL:", ip_layer.ttl)

        # TCP Protocol
        if TCP in packet:

            tcp_layer = packet[TCP]

            print("\n[PROTOCOL: TCP]")
            print("Source Port:", tcp_layer.sport)
            print("Destination Port:", tcp_layer.dport)

        # UDP Protocol
        elif UDP in packet:

            udp_layer = packet[UDP]

            print("\n[PROTOCOL: UDP]")
            print("Source Port:", udp_layer.sport)
            print("Destination Port:", udp_layer.dport)

        # ICMP Protocol
        elif ICMP in packet:

            print("\n[PROTOCOL: ICMP]")
            print("ICMP Type:", packet[ICMP].type)

        else:
            print("\n[PROTOCOL: OTHER IP]")

        # Safe payload preview
        if Raw in packet:

            payload_size = len(packet[Raw].load)

            print("\n[PAYLOAD INFORMATION]")
            print("Payload Size:", payload_size, "bytes")
            print("Payload Content: Hidden (safe mode)")

    else:
        print("\nNon-IP packet detected")

    print("=" * 55)


print("===================================")
print("     BASIC NETWORK SNIFFER")
print("===================================")

print("Starting packet capture...")
print("Press CTRL + C to stop.\n")

try:

    sniff(
        prn=analyze_packet,
        store=False,
        filter="ip"
    )

except KeyboardInterrupt:

    print("\nSniffer stopped successfully.")
    print("Total Packets Captured:", packet_count)
