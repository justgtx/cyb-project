import subprocess
import sys
import logging
from typing import Callable, Optional
from scapy.all import sniff, get_if_list, conf
from scapy.packet import Packet
import os
import platform

logging.basicConfig(
    level = logging.INFO,
    format="%(asctime)s [%(levelname)s %(message)s]",
    datefmt="%H:%M:%S"
)

logger = logging.getLogger("PacketCapture")

class PacketSniffer:
    # Will handle NIC Selection, Promiscuous Mode, and BPF Filtering Utilizing Scapy
    
    def __init__(
        self,
        interface: Optional[str] = None,
        pcap_file: Optional[str] = None,
        bpf_filter: str = "",
        promiscuous: bool = True,
        monitor_mode: bool = True,
        channel: Optional[int] = None
    ):
        self.bpfilter = bpf_filter
        self.promiscuous = promiscuous
        self.pcap_file = pcap_file
        self.channel = channel
        self.monitor_mode = monitor_mode
        
        if self.pcap_file:
            if not os.path.exists(self.pcap_file):
                raise FileNotFoundError(f"PCAP file '{self.pcap_file}' does not exist.")
            self.interface = interface or ""
        else:
            self.interface = interface or self._detect_wifi_interface()
            self._validate_interface()
    def _validate_interface(self) -> None:
        #basically ensures that the required NIC is on the system
        available = get_if_list()
        if self.interface not in available:
            raise ValueError(
                f"Interface '{self.interface}' not found. "
                f"Available interfaces: {', '.join(available)}"
            )
    
    def _detect_wifi_interface(self) -> str:
        # Auto detects the NIC across all OS types.
        os_name = platform.system
        if os_name == "Darwin":  #MacOS
            return "en0"
        if os_name == "Windows":
            from scapy.arch.windows import get_windows_if_list
            for iface in get_if_list():
               name = iface.get("name", "")
               desc = iface.get("description", "")
               if "wi-fi" in name.lower() or "wireless" in desc.lower():
                   return name
            return "Wi-Fi"
        
        # Linux matches standard prefixes
        for iface in get_if_list():
            if iface.startswith(("wlan", "wlp", "wlx")):
                return iface
        return str(conf.iface)
         
    def _validate_interface(self) -> None:
        available = get_if_list()
        if self.interface not in available:
            raise ValueError(
                f"Interface '{self.interface}' not found. "
                f"Available interfaces: {', '.join(available)}"
            )
    
    def _configure_linux_monitor(self) -> None:
        # Switches Linux wlan into 802.11 monitor mode before sniffing.
        try:
            subprocess.run(["ip", "link", "set", self.interface, "down"], check=True)
            subprocess.run(["iw", "dev", self.interface, "set", "type", "monitor"], check=True)
            subprocess.run(["ip", "link", "set", self.interface, "up"], check=True)
            if self.channel is not None:
                subprocess.run(["iw", "dev", self.interface, "set", "channel", str(self.channel)], check=True)
        except (subprocess.CalledProcessError, FileNotFoundError) as err:
            logger.warning(f"Could not configure Linux monitor mode via iw ({err}); relying on Scapy monitor=True.")
    
    #packet writing 
    def start(self, packet_callback: Callable[[Packet],None],packet_count:int=0) -> None:
        if self.pcap_file:
            #offline mode, no need to put NIC in promiscuous mode and scan.
            logger.info("Reading offline PCAP: {self.pcap_file}")
            sniff(
                offline = self.pcap_file,
                filter = self.bpfilter if self.bpfilter else None,
                prn = packet_callback,
                count = packet_count,
                store = False
            )
            return
        
        if self.monitor_mode:
            if platform.system == "Linux":
                self._configure_linux_monitor()
                
            try:
                #Live mode, put NIC in promiscuous mode and scan.
                sniff(
                    iface = self.interface,
                    filter = self.bpfilter if self.bpfilter else None,
                    prn = packet_callback,
                    count = packet_count,
                    store = False,
                    monitor=True
                )
                return
            except (Scapy_Exception, OSError) as err:
                logger.warning(
                    f"Monitor mode unsupported or blocked on '{self.interface}' ({err}). "
                    "Falling back to Managed/Promiscuous Mode..."
                )
    
        logger.info("Starting Managed/Promiscuous capture on '{self.interface}'...")
        sniff(
            iface = self.interface,
            filter = self.bpfilter if self.bpfilter else None,
            prn = packet_callback,
            count = packet_count,
            store = False,
            promisc = self.promiscuous
        )

            
            
if __name__ == "__main__":
    # Quick standalone verification when running `python capture.py` directly
    from scapy.all import RadioTap, Dot11, Dot11Beacon, Dot11Elt, wrpcap
    demo_pcap = "demo_wifi_test.pcap"
    sample_beacon = (
        RadioTap(dBm_AntSignal=-48)
        / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2="aa:bb:cc:dd:ee:ff", addr3="aa:bb:cc:dd:ee:ff")
        / Dot11Beacon()
        / Dot11Elt(ID="SSID", info=b"Test_WiFi_Network")
    )
    wrpcap(demo_pcap, [sample_beacon])

    demo_pcap = "demo_test.pcap"
    wrpcap(demo_pcap, [Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=80)])

    try:
        sniffer = PacketSniffer(pcap_file=demo_pcap, bpf_filter="tcp")
        sniffer.start(packet_callback=lambda pkt: logger.info(f"Packet received -> {pkt.summary()}"))
    finally:
        if os.path.exists(demo_pcap):
            os.remove(demo_pcap)
