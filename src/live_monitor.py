
from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP
from collections import defaultdict
from datetime import datetime

WIFI_INTERFACE = (
    r"\Device\NPF_{2C32D2BC-96E7-4C11-A540-656AC15231EA}"
)

def capture_live_traffic():
    flows = defaultdict(lambda: {
        "packets": 0,
        "bytes": 0,
        "first_seen": None,
        "last_seen": None
    })

    print("\n================================")
    print(" ACTUAL LIVE NETWORK MONITOR")
    print("================================")
    print("Capturing up to 200 packets...")
    print("Duration: 60 seconds")
    print("Press Ctrl+C to stop early.\n")

    def process_packet(packet):
        if IP not in packet:
            return

        ip = packet[IP]
        protocol = "OTHER"
        source_port = 0
        destination_port = 0

        if TCP in packet:
            protocol = "TCP"
            source_port = packet[TCP].sport
            destination_port = packet[TCP].dport

        elif UDP in packet:
            protocol = "UDP"
            source_port = packet[UDP].sport
            destination_port = packet[UDP].dport

        elif ip.proto == 1:
            protocol = "ICMP"

        flow_key = (
            ip.src,
            source_port,
            ip.dst,
            destination_port,
            protocol
        )

        timestamp = float(packet.time)
        flow = flows[flow_key]

        flow["packets"] += 1
        flow["bytes"] += len(packet)

        if flow["first_seen"] is None:
            flow["first_seen"] = timestamp

        flow["last_seen"] = timestamp

    try:
        packets = sniff(
            iface=WIFI_INTERFACE,
            filter="ip",
            prn=process_packet,
            count=200,
            timeout=60,
            store=False
        )

    except KeyboardInterrupt:
        print("\nCapture stopped by user.")

    except Exception as error:
        print("\nCapture error:", error)
        return

    print("\n========== LIVE FLOW SUMMARY ==========")

    if not flows:
        print("No IP traffic captured.")
        return

    for key, data in flows.items():
        src, sport, dst, dport, protocol = key

        duration = (
            data["last_seen"] - data["first_seen"]
        ) * 1000

        print("\nSource:", src, "Port:", sport)
        print("Destination:", dst, "Port:", dport)
        print("Protocol:", protocol)
        print("Packets:", data["packets"])
        print("Bytes:", data["bytes"])
        print("Duration:", round(duration, 2), "ms")

    print("\nTotal flows:", len(flows))
    print("Capture completed:", datetime.now())


if __name__ == "__main__":
    capture_live_traffic()
