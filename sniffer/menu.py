"""
menu.py

This file handles the main menu for the packet sniffer.
It displays the available modes and collects user input.

References:
- https://en.wikipedia.org/wiki/Transmission_Control_Protocol
- https://en.wikipedia.org/wiki/User_Datagram_Protocol
- https://en.wikipedia.org/wiki/Internet_Control_Message_Protocol

Author: Avy Wade
"""

def display_menu():
    """
    Displays the main menu and asks the user to select an option.

    return: the option specified by the user (1-5)
    """

    print("\n" + "-" * 45)
    print(" ★ CYB 3801 GROUP PROJECT: PACKET SNIFFER ★")
    print("-" * 45)

    print("\nProject Authors: \n✪ Amanda Ogbonna \n✪ Avy Wade \n✪ Gio Williams \n✪ Jackson Neering")
    print()
    print("Welcome! Please select an option from the \nmenu below to get started.")

    # Users can choose from three primary modes 
    print("\n1. Test Mode")
    print("2. Beginner Mode")
    print("3. Advanced Mode")
    print("4. Wifi Mode")
    print("5. Exit")
    print("\n" + "-" * 45)
    user_input = input("SELECT AN OPTION (1-5): ").strip()

    return user_input

def get_packet_count():
    """
    Asks the user how many packets they want to capture

    return: the number of packets to capture
    """

    while True:
        user_input = input("\nHow many packets would you like to capture? (0 = unlimited): ").strip()

        # Make sure the user entered a valid number.
        if user_input.isdigit():
            return int(user_input)
        else:
            print("Please enter a valid positive number.")

def get_interface():
    """
    Asks the user whether they want to add their own network interface.

    return: the selected interface, or None
    """

    print("\nCHOOSE: Network Interface ")
    print("1. Automatically select interface")
    print("2. Enter interface manually")
    user_input = input("Select an option (1-2): ").strip()

    if user_input == "2":
        interface = input("Enter interface name: ").strip()

        if interface:
            return interface

    return None

def get_bpf_filter():
    """
    Asks the user to enter a custom BPF filter

    return: the bpf filter entered by the user
    """
    print("\nCHOOSE: BPF Filter")
    print("Examples: tcp, udp, icmp, port 443, tcp port 80")
    bpf_filter = input("\nEnter an option: ").strip()

    return bpf_filter

def display_protocol_explanation():
    """
    Display basic explanations of TCP, UDP, and ICMP
    used in the Beginner Mode for educational purposes. 
    """

    print("\n" + "_" * 45)
    print("    ★ BEGINNER MODE GUIDE: PROTOCOLS ★")
    print("_" * 45)

    print("\n✪ Transmission Control Protocol (TCP)")
    print("A connection-based protocol that provides \nreliable delivery of data. Commonly used for \nwebsites and file transfers")

    print()

    print("✪ User Datagram Protocol (UDP)")
    print("A connectionless protocol that sends data without \nguaranteeing delivery. Commonly used for streaming and DNS.")

    print()

    print("✪ Internet Control Message Protocol (ICMP)") 
    print("Used for network diagnostics and error reporting")
   
    print("_" * 45)

def display_visualization_menu():
    """
    Display the available visualizations from
    the statistics.

    return: The visualization option selected by the user
    """

    print("\n--- ADVANCED STATISTICS ---")
    print("1. Protocol Distribution")
    print("2. Most Common Ports")
    print("3. Packet Size Distribution")
    print("4. Display All")
    user_input = input("\nSelect a visualization (1-4): ").strip()

    return user_input
