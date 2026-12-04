"""
capture.py
The primary file for the packet sniffer. 

Author: Jackson Neering, Gio Williams
"""

import logging
import os 
import platform 
import subprocess
import time 

from typing import Callable, Optional

#from scapy.packet import Packet, IP, Ether, Raw, TCP
from scapy.all import AsyncSniffer, sniff, get_if_list, conf
from scapy.error import Scapy_Exception

from scapy.packet import Packet, Raw
from scapy.layers.l2 import Ether
from scapy.layers.inet import IP, TCP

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
    
    def _detect_wifi_interface(self) -> str:
        os_name = platform.system()

        if os_name == "Darwin":
            return "en0"

        if os_name == "Windows":
            from scapy.arch.windows import get_windows_if_list
            ifaces = get_windows_if_list()
            ignore_keywords = ("loopback", "virtual", "wsl", "hyper-v", "miniport", "bluetooth", "vpn")

            def _to_npcap_device(iface_dict: dict) -> str:
                guid = iface_dict.get("guid", "")
                return f"\\Device\\NPF_{guid}" if guid else iface_dict.get("name", "")

            # 1. Prefer an active physical Wi-Fi adapter if present
            for iface in ifaces:
                name = iface.get("name", "")
                desc = iface.get("description", "")
                if any(k in name.lower() or k in desc.lower() for k in ignore_keywords):
                    continue
                if "wi-fi" in name.lower() or "wireless" in desc.lower():
                    return _to_npcap_device(iface)

            # 2. Otherwise pick the active physical Ethernet adapter with a real IPv4 address
            for iface in ifaces:
                name = iface.get("name", "")
                desc = iface.get("description", "")
                ips = [ip for ip in iface.get("ips", []) if "." in ip and not ip.startswith("169.254.")]
                if not any(k in name.lower() or k in desc.lower() for k in ignore_keywords) and ips:
                    return _to_npcap_device(iface)

            return str(conf.iface)

        # Linux / Docker fallback
        available = get_if_list()
        for iface in available:
            if iface.startswith(("wlan", "wlp", "wlx")):
                return iface
        default_iface = str(conf.iface)
        return default_iface if default_iface in available else (available[0] if available else "lo")
         
    def _validate_interface(self) -> None:
        available = get_if_list()
        if self.interface in available:
            return

        if platform.system() == "Windows":
            from scapy.arch.windows import get_windows_if_list
            for iface in get_windows_if_list():
                if self.interface.lower() in (iface.get("name", "").lower(), iface.get("description", "").lower()):
                    npcap_dev = f"\\Device\\NPF_{iface.get('guid', '')}"
                    if npcap_dev in available:
                        self.interface = npcap_dev
                        return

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
    
    def _run_async_sniff(self, packet_callback: Callable[[Packet], None], packet_count: int, monitor: bool) -> None:
        packet_seen = False

        def _wrapped_callback(pkt: Packet) -> None:
            nonlocal packet_seen
            packet_seen = True
            packet_callback(pkt)

        sniffer = AsyncSniffer(
            iface=self.interface,
            filter=self.bpfilter if self.bpfilter else None,
            prn=_wrapped_callback,
            count=packet_count,
            store=False,
            monitor=monitor,
            promisc=self.promiscuous if not monitor else False
        )
        sniffer.start()
        time.sleep(0.3)

        if getattr(sniffer, "exception", None):
            raise sniffer.exception
        if not packet_seen and not sniffer.running and (not sniffer.thread or not sniffer.thread.is_alive()):
            raise Scapy_Exception("Sniffer thread exited immediately (check Administrator privileges or promiscuous mode support).")

        try:
            while sniffer.running or (sniffer.thread and sniffer.thread.is_alive()):
                time.sleep(0.2)
        except KeyboardInterrupt:
            if sniffer.running:
                sniffer.stop()
            raise
    
    # Packet writing 
    def start(self, packet_callback: Callable[[Packet], None], packet_count: int = 0) -> None:
        if self.pcap_file:
            logger.info(f"Reading offline PCAP: {self.pcap_file}")
            sniff(
                offline=self.pcap_file,
                filter=self.bpfilter if self.bpfilter else None,
                prn=packet_callback,
                count=packet_count,
                store=False
            )
            return

        if self.monitor_mode:
            if platform.system() == "Linux":
                self._configure_linux_monitor()
            try:
                logger.info(f"Starting 802.11 Monitor Mode capture on '{self.interface}'...")
                self._run_async_sniff(packet_callback, packet_count, monitor=True)
                return
            except (Scapy_Exception, OSError) as err:
                logger.warning(f"Monitor mode unavailable on '{self.interface}' ({err}). Falling back to Managed Mode...")

        logger.info(f"Starting Managed/Promiscuous capture on '{self.interface}'...")
        self._run_async_sniff(packet_callback, packet_count, monitor=False)

            
            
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
