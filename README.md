# CYB-project
cyb class

**Packet Sniffer:**
- main.py : Entry point: CLI arguments, initializes components, ties the pipeline together
- capture.py : Network Interface Card (NIC) + Promiscuous Mode + BPF Filter Handling
-   NOTE: add offline (pcap) mode initially, and then develop it for active network sniffing.
- dissector.py : Parse raw bytes and layers into clean data objects
- logger.py : Console formatting, live alerts, and .pcap

<br>

**Test Scripts (Scapy-generated traffic):**
- icmp_test.py : Sends ICMP test packets to loopback (echo request, echo reply, destination unreachable, time exceeded, large payload)
- udp_test.py : Sends UDP test packets to loopback (basic, different ports, no payload, DNS port 53, large payload)
- tcp_test.py : Sends TCP test packets to loopback (basic SYN, SYN with different ports, ACK, SYN+ACK, ACK with payload, SYN with large payload)
- NOTE: each test file has a run() function that main.py will call once the sniffer is listening/completed. Each test can also be run by itself.

**(NEW) Different Modes**
1. Test Mode: generated TCP, UDP, and ICMP traffic.
2. Beginner Mode: live traffic with a predefined filter. Simple visualizations.
3. Advanced Mode: live traffic using a custom BPF filter. More visualizations.
4. Wifi Mode
5. Exit the packet sniffer

**Running the Packet Sniffer:** <br>
Our packet sniffer code (all relevant files) is delivered within a .zip file.
Users simply run the main script using the following command:

python main.py

<br>
