"""
dissector.py

Author: Gio Williams
"""

import socket
import struct
from dataclasses import dataclass
from typing import Optional
from scapy.packet import Packet as ScapyPacket
from scapy.layers.l2 import Ether
from scapy.layers.inet import IP
from scapy.layers.dot11 import RadioTap, Dot11, Dot11Beacon, Dot11ProbeReq, Dot11WEP
from scapy.layers.inet6 import IPv6

@dataclass
class IPv6Header:
    version: int        # 4 bits
    traffic_class: int  # 8 bits
    flow_label: int     # 20 bits
    payload_length: int # 16 bits
    next_header: int    # 8 bits (6=TCP, 17=UDP, 58=ICMPv6)
    hop_limit: int      # 8 bits
    src_ip: str         # 128 bits
    dst_ip: str         # 128 bits

@dataclass
class IPv4Header:
    version: int #4 bits
    header_len: int     #4 bits       # header length in bytes
    type_of_service:int #8 bits
    total_length: int #16 bits
    identification: int #16 bits
    flags: int #3
    fragment_offset: int #13 bits
    ttl: int   #8 bits
    protocol: int    #8bits   # 1=ICMP, 6=TCP, 17=UDP
    checksum: int   #16 
    src_ip: str #32 bits
    dst_ip: str #32 bits

@dataclass
class WirelessHeader:
    frame_type: str         # "Management", "Control", "Data", or "Unknown"
    subtype: int
    src_mac: Optional[str]  # Transmitter Address (addr2)
    dst_mac: Optional[str]  # Receiver Address (addr1)
    bssid: Optional[str]    # Access Point BSSID (addr3)
    ssid: Optional[str] = None
    rssi_dbm: Optional[int] = None
    encrypted: bool = False
    
@dataclass
class Packet:
    raw_data: bytes
    ip: Optional[IPv4Header | IPv6Header] = None   # None for non-IP frames like ARP
    wifi: Optional[WirelessHeader] = None
    tcp: Optional[dict] = None
    udp: Optional[dict] = None

_DOT11_TYPES = {
    0: "Management",
    1: "Control",
    2: "Data",
}

def parse_ipv4(data: bytes) -> IPv4Header:
    if len(data) < 20:# stops overflow error and limits the amount of data in each section
        raise ValueError("truncated IPv4 header")
    (ver_ihl, tos, total, ident, flags_frag,
     ttl, proto, csum, src, dst) = struct.unpack("!BBHHHBBH4s4s", data[:20])
    return IPv4Header(
        ver_ihl >> 4,
        (ver_ihl & 0x0F) * 4,
        tos,
        total,
        ident,
        flags_frag >> 13,
        (flags_frag & 0x1FFF) * 8,
        ttl,
        proto,
        csum,
        socket.inet_ntoa(src),
        socket.inet_ntoa(dst),
    )

def parse_ipv6(data: bytes) -> IPv6Header:
    if len(data) < 40:
        raise ValueError("truncated IPv6 header")
    ver_tc_fl, payload_len, next_hdr, hop_limit, src, dst = struct.unpack(
        "!IHBB16s16s", data[:40]
    )
    return IPv6Header(
        version=(ver_tc_fl >> 28) & 0x0F,
        traffic_class=(ver_tc_fl >> 20) & 0xFF,
        flow_label=ver_tc_fl & 0xFFFFF,
        payload_length=payload_len,
        next_header=next_hdr,
        hop_limit=hop_limit,
        src_ip=socket.inet_ntop(socket.AF_INET6, src),
        dst_ip=socket.inet_ntop(socket.AF_INET6, dst),
    )
    
def parse_dot11(scapy_pkt: ScapyPacket) -> WirelessHeader:
    dot11 = scapy_pkt[Dot11]
    frame_type = _DOT11_TYPES.get(dot11.type, "Unknown")

    rssi = None
    if scapy_pkt.haslayer(RadioTap):
        rssi = getattr(scapy_pkt[RadioTap], "dBm_AntSignal", None)

    ssid = None
    if scapy_pkt.haslayer(Dot11Beacon) or scapy_pkt.haslayer(Dot11ProbeReq):
        try:
            raw_ssid = scapy_pkt[Dot11Beacon].network_stats().get("ssid") if scapy_pkt.haslayer(Dot11Beacon) else None
            if raw_ssid is None and scapy_pkt.info:
                raw_ssid = scapy_pkt.info.decode("utf-8", errors="replace")
            ssid = raw_ssid if raw_ssid else "<hidden>"
        except Exception:
            ssid = "<hidden>"

    # Protected Frame bit (FCfield & 0x40) or Dot11WEP/CCMP indicates WPA2/WPA3 encrypted payload
    is_encrypted = bool(dot11.FCfield & 0x40) or scapy_pkt.haslayer(Dot11WEP)

    return WirelessHeader(
        frame_type=frame_type,
        subtype=dot11.subtype,
        dst_mac=dot11.addr1,
        src_mac=dot11.addr2,
        bssid=dot11.addr3,
        ssid=ssid,
        rssi_dbm=rssi,
        encrypted=is_encrypted,
    )


def dissect_packet(scapy_pkt: ScapyPacket) -> Packet:
    """Dissects 802.11 Monitor Mode frames, IPv4, and IPv6 packets."""
    raw_bytes = bytes(scapy_pkt)
    wifi_hdr: Optional[WirelessHeader] = None
    ip_hdr: Optional[IPv4Header | IPv6Header] = None
    tcp_info: Optional[dict] = None
    udp_info: Optional[dict] = None

    if scapy_pkt.haslayer(Dot11):
        wifi_hdr = parse_dot11(scapy_pkt)

    if scapy_pkt.haslayer(IP):
        ip_hdr = parse_ipv4(bytes(scapy_pkt[IP]))
    elif scapy_pkt.haslayer(IPv6):
        ip_hdr = parse_ipv6(bytes(scapy_pkt[IPv6]))

    if scapy_pkt.haslayer(TCP):
        tcp_info = {
            "src_port": scapy_pkt[TCP].sport,
            "dst_port": scapy_pkt[TCP].dport,
            "flags": str(scapy_pkt[TCP].flags),
            "seq": scapy_pkt[TCP].seq,
        }
    elif scapy_pkt.haslayer(UDP):
        udp_info = {
            "src_port": scapy_pkt[UDP].sport,
            "dst_port": scapy_pkt[UDP].dport,
        }

    return Packet(
        raw_data=raw_bytes,
        ip=ip_hdr,
        wifi=wifi_hdr,
        tcp=tcp_info,
        udp=udp_info,
    )