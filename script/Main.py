#scapy3 imports
from matplotlib.path import Path
from scapy.all import AsyncSniffer
import threading
import sys
import time 
import socket
import struct
import signal 
from capture import *
from dissector import *
from logger import PacketLogger
import argparse
import subprocess
import sys
import time
from pathlib import Path
#from tcp_test import *
#from udp_test import *

try:
    from dissector import dissect_packet
except ImportError:
    dissect_packet = None
    
def get_loopback_interface() -> str:
    #Returns the name of the loopback interface based on the OS.
    if conf.loopback_name:
        return conf.loopback_name
    return "lo"

def _fallback_extract(pkt) -> dict | None:
    if not pkt.haslayer("IP"):
        return None
    
    raw_payload = (
        pkt["Raw"].load.decode(errors="replace")
        if pkt.haslayer("Raw")
        else None
    )
    
    data = {
        "src_ip": pkt["IP"].src,
        "dst_ip": pkt["IP"].dst,
        "protocol": pkt["IP"].proto,
        "payload_len": len(pkt["IP"].payload),
        "payload": raw_payload[:60],
    }
    
    if pkt.haslayer("TCP"):
        data["protocol"] = "TCP"
        data["tcp"] = {
            "src_port": pkt["TCP"].sport,
            "dst_port": pkt["TCP"].dport,
            "flags": str(pkt["TCP"].flags),
            "seq": pkt["TCP"].seq,
        }
    elif pkt.haslayer("UDP"):
        data["protocol"] = "UDP"
        data["udp"] = {
            "src_port": pkt["UDP"].sport,
            "dst_port": pkt["UDP"].dport,
        }

    return data

def process_packet(pkt, logger: PacketLogger) -> None:
    if dissect_packet:
        data = dissect_packet(pkt)
    else:
        data = _fallback_extract(pkt)

    if data:
        logger.log_packet(data)
        
def main() -> None:
    parser = argparse.ArgumentParser(description="CYB 3801 Packet Sniffer")
    parser.add_argument("--loopback", action="store_true", help="Run loopback TCP/UDP self-test")
    parser.add_argument("--iface", type=str, default=None, help="Specific interface (e.g., Ethernet, Wi-Fi, en0, wlan0)")
    parser.add_argument("--count", type=int, default=0, help="Number of packets to capture (0 = unlimited until Ctrl+C)")
    args = parser.parse_args()

    logger = PacketLogger(log_dir="logs", json_filename="test_capture.jsonl")

    if args.loopback:
        # Docker / local loopback test mode
        iface = args.iface or get_loopback_interface()
        bpf_filter = "ip host 127.0.0.1 and (port 9999 or port 8888 or port 53)"
        sniffer = PacketSniffer(interface=iface, bpf_filter=bpf_filter, monitor_mode=False)

        script_dir = Path(__file__).resolve().parent
        # Run test generators in a background thread after sniffer starts
        import threading
        def send_test_traffic():
            time.sleep(1.0)
            logger.info("Sending TCP test packets...")
            subprocess.run([sys.executable, str(script_dir / "tcp_test.py")], check=True)
            logger.info("Sending UDP test packets...")
            subprocess.run([sys.executable, str(script_dir / "udp_test.py")], check=True)

        threading.Thread(target=send_test_traffic, daemon=True).start()
        sniffer.start(packet_callback=lambda pkt: process_packet(pkt, logger), packet_count=20)
    else:
        # Live Wi-Fi Monitor Mode (macOS/Linux) or Ethernet/Managed fallback (Windows desktop)
        sniffer = PacketSniffer(interface=args.iface, bpf_filter="", monitor_mode=True)
        logger.info(f"Capturing live traffic on '{sniffer.interface}' (Press Ctrl+C to stop)...")
        try:
            sniffer.start(packet_callback=lambda pkt: process_packet(pkt, logger), packet_count=args.count)
        except KeyboardInterrupt:
            logger.info("Capture stopped by user.")

    logger.info(f"Done. Total packets logged: {logger.packet_cnt}")


if __name__ == "__main__":
    main()