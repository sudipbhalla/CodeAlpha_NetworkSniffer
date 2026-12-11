"""Basic network sniffer. Run only on a network/device you are allowed to monitor."""
from datetime import datetime

from scapy.all import ICMP, IP, TCP, UDP, Raw, sniff


def show_packet(packet):
    if IP not in packet:
        return

    ip = packet[IP]
    protocol, ports = f"Other ({ip.proto})", ""

    if TCP in packet:
        protocol = "TCP"
        ports = f"{packet[TCP].sport} -> {packet[TCP].dport}"
    elif UDP in packet:
        protocol = "UDP"
        ports = f"{packet[UDP].sport} -> {packet[UDP].dport}"
    elif ICMP in packet:
        protocol = "ICMP"

    print(f"\n[{datetime.now():%H:%M:%S}] {protocol}  {ip.src} -> {ip.dst}")
    if ports:
        print(f"  Ports  : {ports}")
    print(f"  Length : {len(packet)} bytes")
    if Raw in packet:
        print(f"  Payload: {packet[Raw].load[:60]!r}")


if __name__ == "__main__":
    print("Capturing 50 packets... (Ctrl+C to stop)")
    sniff(filter="ip", prn=show_packet, store=False, count=50)
    print("\nDone.")
