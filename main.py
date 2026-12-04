"""
Main.py

This is the main entry point for the Packet Sniffer.

It provides four capture modes:
1. Test Mode: generated TCP, UDP, and ICMP traffic.
2. Beginner Mode: live traffic with a predefined filter. Simple visualizations.
3. Advanced Mode: live traffic using a custom BPF filter. More visualizations.
4. Wifi Mode

References:
- https://scapy.readthedocs.io/en/latest/

Authors:
Jackson Neering (_fallback_extract, get_loopback_interface, process_packet, wifi_mode, main)
Avy Wade: (send_test_traffic, test_mode, beginner_mode, advanced_mode, main, save_session_pacap)
"""

import subprocess
import sys
import time
from pathlib import Path
from datetime import datetime

from scapy.all import conf, AsyncSniffer, wrpcap

from sniffer.capture import PacketSniffer
from sniffer.dissector import dissect_packet
from logging_system.logger import PacketLogger
from logging_system.packet_statistics import PacketStatistics
from sniffer.menu import *
import platform

# Establish project directories
PROJECT_DIR = Path(__file__).resolve().parent
LOG_DIR = PROJECT_DIR / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)

# Capture every packet for each session
captured_packets = []
    
def get_loopback_interface() -> str:
    """
    Gets the system's loopback interface.

    return: the name of the loopback interface
    """
    
    # Returns the name of the loopback interface based on the OS.
    if conf.loopback_name:
        return conf.loopback_name
    return "lo"

def _fallback_extract(pkt) -> dict | None:
    """
    Fallback approach if the dissector's
    "dissect_packet" method does not work as expected.
    """
    if pkt.haslayer("IP"):
        ip_layer = pkt["IP"]
        proto = ip_layer.proto
        payload_len = len(ip_layer.payload)
    elif pkt.haslayer("IPv6"):
        ip_layer = pkt["IPv6"]
        proto = ip_layer.nh
        payload_len = ip_layer.plen
    else:
        return None
    
    raw_payload = (
        pkt["Raw"].load.decode(errors="replace")
        if pkt.haslayer("Raw")
        else None
    )
    
    data = {
        "src_ip": ip_layer.src,
        "dst_ip": ip_layer.dst,
        "protocol": proto,
        "payload_len": payload_len,
        "payload": raw_payload[:60] if raw_payload else None,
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

def process_packet(pkt, logger: PacketLogger, statistics) -> None:
    """
    Process a captured packet using the dissector,
    logger, and packet statistics class.

    param pkt: the Scapy packet recieved from the network
    param logger: the PacketLogger
    param stats: PacketStatistics used to collect the statistics
    return: None
    """
    captured_packets.append(pkt)

    # Parse the packet using the dissector (or fallback interface)
    try:
        data = dissect_packet(pkt)

        if data is None:
            data = data = _fallback_extract(pkt)
    
    except Exception:
        data = _fallback_extract(pkt)

    # Save the parsed packet to the logger
    if data:
        logger.log_packet(data)

    # Collect the packet's statistics
    statistics.record_packet(pkt)
    
def send_test_traffic(script_directory):
    """
    Executes each test script after the sniffer has started:
        1. tcp_test.py
        2. udp_test.py
        3. icmp_test.py

    param script_directory: the directory containing the test scripts
    return: None
    """

    # Give the sniffer enough time to start
    time.sleep(3.0)

    # Run each test script
    test_scripts = ["tcp_test.py", "udp_test.py", "icmp_test.py"]
    for test in test_scripts:
        print(f"\nRUNNING TEST: {test}")
        subprocess.run([sys.executable, str(script_directory / test)], cwd=PROJECT_DIR, check=True)

def test_mode(logger):
    """
    Runs the TCP, UDP, and ICMP test scripts and captures their traffic.

    param logger: the PacketLogger
    return: None
    """

    print("\nStarting: TEST MODE...")

    # Test packets will be sent through the loopback interface by default
    interface = get_loopback_interface()
    bpf_filter = "host 127.0.0.1 and (icmp or port 9999 or port 8888 or port 53)"

    # Create the packet sniffer (use AsyncSniffer for tests) and statistics collector
    test_sniffer = AsyncSniffer(iface=interface, filter=bpf_filter, store=False, prn=lambda pkt: process_packet(pkt, logger, test_statistics),)
    test_statistics = PacketStatistics()

    # Get the directory that contains the test scripts
    script_directory = PROJECT_DIR / "tests"

    # Start the sniffer, send the test traffic
    test_sniffer.start()
    time.sleep(2.0)
    send_test_traffic(script_directory)

    # Display the results after capture finishes
    print("\n" + "~" * 45)
    print("TEST MODE RESULTS: ")
    test_statistics.print_protocol_summary()
    test_sniffer.stop()

def beginner_mode(logger):
    """
    Beginner Mode: captures live network traffic using a predefined filter,
    displays basic visualizations

    param logger: the PacketLogger
    return: None
    """

    print("\n Starting BEGINNER MODE...")

    display_protocol_explanation()     # Explain the three protocols first (for beginner education)
    interface = get_interface()        # Let the user select a network interface
    packet_count = get_packet_count()  # Ask how many packets the user wants to capture

    # Use a predefined filter for the three main protocols
    bpf_filter = "tcp or udp or icmp"
    print(f"\nUsing filter: {bpf_filter}")

    # Create the sniffer and statistics collector
    beginner_sniffer = PacketSniffer(interface=interface, bpf_filter=bpf_filter, monitor_mode=False)
    beginner_statistics = PacketStatistics()

    # Start the packet sniffer
    try:
        beginner_sniffer.start(packet_callback=lambda pkt: process_packet(pkt, logger, beginner_statistics), packet_count=packet_count)
    except KeyboardInterrupt:
        print("\nCapture stopped by user.")

    # Display a basic summary after capture is done (number of packets per protocol)
    beginner_statistics.print_protocol_summary()

def advanced_mode(logger):
    """
    Advanced Mode: captures live traffic using a filter that is provided
    by the user. Also displays more visualizations than Beginner mode. 

    param logger: the PacketLogger
    return: None
    """

    print("\n Starting ADVANCED MODE...")

    interface = get_interface()        # Let the user select a network interface
    packet_count = get_packet_count()  # Ask how many packets the user wants to capture

    # Ask the user for a bpf filter
    bpf_filter = get_bpf_filter()
    if not bpf_filter:
        print("No filter entered by user. Capturing all available traffic.")
    else:
        print(f"\nUsing filter: {bpf_filter}")

    # Create the sniffer and the statistics collector
    advanced_sniffer = PacketSniffer(interface=interface, bpf_filter=bpf_filter, monitor_mode=False)
    advanced_statistics = PacketStatistics()

    # Start the packet sniffer
    try:
        advanced_sniffer.start(packet_callback=lambda pkt: process_packet(pkt, logger, advanced_statistics), packet_count=packet_count)
    except KeyboardInterrupt:
        print("\nCapture stopped by user.")

    # Show the menu for available visualizations (only for advanced mode)
    while True:
        user_input = display_visualization_menu()

        if user_input == "1":
            advanced_statistics.print_protocol_chart()
        elif user_input == "2":
            advanced_statistics.print_port_chart()
        elif user_input == "3":
            advanced_statistics.print_packet_size_chart()
        elif user_input == "4":
            advanced_statistics.print_all_statistics()
        else:
            print("Invalid option. Please select 1-4.")
            continue

        # Let the user choose again if they want
        again = input("\nWould you like to view another visualization? (y/n): ").strip().lower()
        if again != "y":
            break

def wifi_mode(logger):     
    """
    Wifi Mode: runs the packet sniffer in Wi-Fi monitor mode. 

    param logger: the PacketLogger
    param interface: network interface used for Wifi capture
    return: None
    """      

    print("\n Starting WIFI MODE...")

    # Ask how many packets the user wants to capture
    packet_count = get_packet_count()
    
    # Keep en0 associated on macOS so IPv4/IPv6 traffic flows; attempt monitor mode elsewhere
    use_monitor = platform.system() != "Darwin"
    wifi_sniffer = PacketSniffer(
        interface=None,
        bpf_filter="",
        monitor_mode=use_monitor,
    )
    wifi_statistics = PacketStatistics()

    print(f"\nUsing network interface: {wifi_sniffer.interface}")
    logger.info(f"Capturing live Wi-Fi traffic on '{wifi_sniffer.interface}'...")

    start_count = len(captured_packets)

    def _wifi_callback(pkt):
        process_packet(pkt, logger, wifi_statistics)
        session_count = len(captured_packets) - start_count
        #if session_count % 10 == 0 or session_count == 1:
         #   print(f"\rPackets captured this session: {session_count}\n", end="", flush=True)

    # Start the packet sniffer
    try:
        wifi_sniffer.start(packet_callback=_wifi_callback, packet_count=packet_count)
        print()
    except KeyboardInterrupt:
        print()
        logger.info("Wi-Fi capture stopped by user.")

    # Display capture statistics
    print("\n" + "~" * 45)
    print("\nWIFI MODE RESULTS")
    wifi_statistics.print_protocol_summary()

def save_session_pcap():
    """
    Saves every packet captured this session to a .pcap file in the logs folder.

    A PCAP file can only hold one interface type, so packets are 
    grouped by type and one file is written per group.
 
    return: None
    """

    # Check that packets were actually captures
    if not captured_packets:
        print("No packets were captured, so no .pcap file was saved.")
        return

    # Group the packets by their first layer
    groups = {}
    for packet in captured_packets:
        groups.setdefault(type(packet).__name__, []).append(packet)

    # One file per group name with the time
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    for layer_name, packets in groups.items():
        path = LOG_DIR / f"session_{timestamp}_{layer_name}.pcap"
        wrpcap(str(path), packets)
        print(f"Saved {len(packets)} packets to {path}")

def main():
    # Create one logger that is shared
    logger = PacketLogger(str(LOG_DIR), json_filename="test_capture.jsonl")

    # Keep displaying the menu until the user chooses Exit (5)
    while True:
        user_input = display_menu()
        if user_input == "1":
            test_mode(logger)       # Test Mode
        elif user_input == "2":
            beginner_mode(logger)   # Beginner Mode
        elif user_input == "3":
            advanced_mode(logger)   # Advanced Mode
        elif user_input == "4":
            wifi_mode(logger)       # Wifi Mode
        elif user_input == "5":
            print("\nExiting Packet Sniffer...")
            print("Saved session .pcap file(s)")
            save_session_pcap()
            break
        else:
            print("\nInvalid selection. Please choose (1-5).")

        # Display the total number of packets logged 
        print(f"\nTotal packets logged: {logger.packet_cnt}")

if __name__ == "__main__":
    main()



