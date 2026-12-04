"""
packet_statistics.py

Collects different packet statistics while the packet sniffer is running,
the specific statistics are as follows:

- PROTOCOL SUMMARY: the total number of packets for each protocol
- PROTOCOL DISTRIBUTION: bar chart, each protocol and its packet count
- MOST COMMON PORTS: bar chart, top five most common ports
- PACKET SIZE DISTRIBUTION: bar chart, packet sizes (in bytes)

References:
- https://docs.python.org/3/library/collections.html#collections.Counter

Author: Avy Wade
"""

from collections import Counter
from scapy.all import IP, TCP, UDP, ICMP

class PacketStatistics:
    """
    This class collects and displays statistics about
    captured packets. Helps to visualize the packet data 
    in the Test, Beginner, and Advanced modes. 
    """

    def __init__(self):
        
        self.total_packets = 0         # Total packets
        self.protocols = Counter()     # How many packets belong to each protocol
        self.ports = Counter()         # Ports that appear most often
        self.packet_sizes = Counter()  # Group packet sizes into fixed ranges

    def record_packet(self, packet):
        """
        Records necessary information from one captured Scapy packet

        param packet: the Scapy packet recieved by the sniffer
        return: None
        """

        self.total_packets += 1

        # Identify the protocol used by the packet
        if packet.haslayer(TCP):
            self.protocols["TCP"] += 1

            # Record both the source (sport) and destination ports (dport)
            self.ports[packet[TCP].sport] += 1
            self.ports[packet[TCP].dport] += 1
        
        elif packet.haslayer(UDP):
            self.protocols["UDP"] += 1
            self.ports[packet[UDP].sport] += 1
            self.ports[packet[UDP].dport] += 1

        elif packet.haslayer(ICMP):
            self.protocols["ICMP"] += 1

        elif packet.haslayer(IP):
            self.protocols["Other IP"] += 1

        else:
            self.protocols["Other"] += 1


        # Get the size of the packet, place it into the corresponding range
        packet_size = len(packet)

        if packet_size <= 100:
            self.packet_sizes["0-100 bytes"] += 1
        elif packet_size <= 500:
            self.packet_sizes["101-500 bytes"] += 1
        elif packet_size <= 1000:
            self.packet_sizes["501-1000 bytes"] += 1
        else:
            self.packet_sizes["1000+ bytes"] += 1

    def print_protocol_summary(self):
        """
        Prints the total number of packets for each protocol.

        return: None
        """

        print("\n--- PROTOCOL SUMMARY ---")
        print(f"Total packets captured: {self.total_packets}")

        # Display each protocol and its packet count
        for protocol, count in self.protocols.most_common():
            percentage = (count / self.total_packets) * 100
            print(f"{protocol:<12} {count:>5} packets ({percentage:.1f}%)")

    def print_protocol_chart(self):
        """
        Prints a basic bar chart of the protocol distribution.

        return: None
        """

        print("\n--- PROTOCOL DISTRIBUTION ---")

        # Find the largest count (so the bars can be scaled)
        largest_count = max(self.protocols.values(), default=1)

        for protocol, count in self.protocols.most_common():
            bar_length = int((count / largest_count) * 30)
            bar = "#" * bar_length
            print(f"{protocol:<12} | {bar} {count}")

    def print_port_chart(self):
        """
        Prints a bar chart for the most common TCP and UDP ports.

        return: None
        """

        print("\n--- MOST COMMON PORTS ---")

        # Check that ports were actually captures
        if not self.ports:
            print("No TCP or UDP ports were captured.")
            return

        # Only display the top five ports
        for port, count in self.ports.most_common(5):
            bar = "#" * count
            print(f"Port {port:<6} | {bar} {count}")

    def print_packet_size_chart(self):
        """
        Prints packet counts grouped by packet size as a bar chart.

        return: None
        """

        print("\n--- PACKET SIZE DISTRIBUTION ---")

        size_ranges = ["0-100 bytes", "101-500 bytes", "501-1000 bytes", "1000+ bytes"]

        for size_range in size_ranges:
            count = self.packet_sizes[size_range]
            bar = "#" * count
            print(f"{size_range:<15} | {bar} {count}")

    def print_all_statistics(self):
        """
        This helper function displays all of the statistics

        return: none
        """

        self.print_protocol_summary()
        self.print_protocol_chart()
        self.print_port_chart()
        self.print_packet_size_chart()

