from scapy.all import rdpcap
from collections import Counter
import pandas as pd

# Load pcap file
file = "test1.pcap"   # <-- your file name
packets = rdpcap(file)

print(f"\nTotal Packets Captured: {len(packets)}")

# Data storage
protocols = []
src_ips = []
dst_ips = []
ports = []

# Process packets
for packet in packets:
    if packet.haslayer("IP"):
        ip = packet["IP"]
        src_ips.append(ip.src)
        dst_ips.append(ip.dst)

        # Protocol detection
        if packet.haslayer("TCP"):
            protocols.append("TCP")
            ports.append(packet["TCP"].dport)

        elif packet.haslayer("UDP"):
            protocols.append("UDP")
            ports.append(packet["UDP"].dport)

        elif packet.haslayer("ICMP"):
            protocols.append("ICMP")

# -----------------------------
# 📊 Analysis Section
# -----------------------------

print("\n--- Protocol Summary ---")
proto_count = Counter(protocols)
for proto, count in proto_count.items():
    print(f"{proto}: {count}")

print("\n--- Top Source IPs ---")
for ip, count in Counter(src_ips).most_common(5):
    print(f"{ip}: {count}")

print("\n--- Top Destination IPs ---")
for ip, count in Counter(dst_ips).most_common(5):
    print(f"{ip}: {count}")

print("\n--- Most Used Ports ---")
for port, count in Counter(ports).most_common(5):
    print(f"Port {port}: {count}")

# -----------------------------
# 💾 Save to CSV
# -----------------------------

data = {
    "Source IP": src_ips,
    "Destination IP": dst_ips
}

df = pd.DataFrame(data)
df.to_csv("network_analysis.csv", index=False)

print("\n✅ Analysis saved to network_analysis.csv")
