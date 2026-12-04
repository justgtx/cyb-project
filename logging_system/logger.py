"""
logger.py
Adds the logging functionality.

Author: Jackson Neering
"""

import json
import logging
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.sax import handler

class PacketLogger:
    # Handles the console summary output and saving of packet data to a JSON file.
    # Uses parsed packet produced by dissector.py
    
    def __init__(
        self,
        log_dir: str = "logs",
        json_filename: str = "packet_log.json",
        enable_console: bool = True,
        enable_file: bool = True
    ) -> None:
        self.enable_console = enable_console
        self.enable_file = enable_file
        self.packet_cnt = 0
        self.log_path = Path(log_dir) / json_filename
        if self.enable_file:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            
        self._sys_logger = logging.getLogger("PacketLogger")
        if not self._sys_logger.hasHandlers():
            handler = logging.StreamHandler()
            formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
            
            handler.setFormatter(formatter)
            self._sys_logger.addHandler(handler)
            self._sys_logger.setLevel(logging.INFO)
        
    def info(self, message: str) -> None:
        # logs operational status messages like start/stop
        self._sys_logger.info(message)
    def error(self, message: str) -> None:
        # log capture or parsing errors.
        self._sys_logger.error(message)
    def log_packet(self, packet_data: Any) -> None:
        #prints a one-line summary of the packet to the console and saves the full packet data to a JSON file.
        self.packet_cnt += 1
        data = self._normalize(packet_data)
        
        if "logged_at" not in data:
            data["logged_at"] = datetime.now(timezone.utc).isoformat()
        if self.enable_console:
            print(self._format_summary(data), flush=True)
        if self.enable_file:
            self._write_jsonl(data)
            
    def _serialize_bytes(self, obj: Any) -> Any:
        if isinstance(obj, bytes):
            return obj.hex()
        if isinstance(obj, dict):
            return {k: self._serialize_bytes(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._serialize_bytes(v) for v in obj]
        return obj

    def _normalize(self, packet_data: Any) -> dict[str, Any]:
        if is_dataclass(packet_data) and not isinstance(packet_data, type):
            raw_dict = asdict(packet_data)
        elif isinstance(packet_data, dict):
            raw_dict = dict(packet_data)
        else:
            raw_dict = {"raw_repr": repr(packet_data)}
        return self._serialize_bytes(raw_dict)
    
    def _format_summary(self, data: dict[str, Any]) -> str:
        #builds concise one-line summary of the packet for console output
        ts = data.get("timestamp") or data.get("logged_at") or "N/A"
        proto = self._detect_protocol(data)
        src, dst = self._extract_endpoints(data)
        details = self._extract_details(data, proto)
        base = f"[{self.packet_cnt:04d}] {ts} | {proto:<5} | {src} -> {dst}"
        return f"{base} | {details}" if details else base
    
    def _extract_endpoints(self, data: dict[str, Any]) -> tuple[str, str]:
        # Extracts source and destination addresses.

        ip_layer = data.get("ipv4") or data.get("ip") or data
        arp_layer = data.get("arp") or {}
        eth_layer = data.get("eth") or data.get("ethernet") or {}

        src_ip = ip_layer.get("src_ip") or arp_layer.get("src_ip")
        dst_ip = ip_layer.get("dst_ip") or arp_layer.get("dst_ip")

        if src_ip and dst_ip:
            tcp = data.get("tcp") or {}
            udp = data.get("udp") or {}

            src_port = tcp.get("src_port") or udp.get("src_port")
            dst_port = tcp.get("dst_port") or udp.get("dst_port")

            src = f"{src_ip}:{src_port}" if src_port else str(src_ip)
            dst = f"{dst_ip}:{dst_port}" if dst_port else str(dst_ip)

            return src, dst
        
        src_mac = eth_layer.get("src_mac") or "N/A"
        dst_mac = eth_layer.get("dst_mac") or "N/A"

        return src_mac, dst_mac
    
    def _extract_details(self, data: dict[str, Any], proto: str) -> str:
        #extracts protocol-specific details for the summary line
        if data.get("tcp"):
            flags = data["tcp"].get("flags", "")
            seq = data["tcp"].get("seq", "")
            return f"Flags={flags} Seq={seq}".strip()
        if data.get("icmp"):
            icmp_type = data["icmp"].get("type", "")
            code = data["icmp"].get("code", "")
            return f"Type={icmp_type} Code={code}".strip()
        if data.get("arp"):
            op = data["arp"].get("op") or data["arp"].get("operation", "")
            return f"Op={op}"
        payload_len = data.get("payload_len") or data.get("length")
        return f"Len={payload_len}" if payload_len is not None else ""
    
    def _write_jsonl(self, data: dict[str, Any]) -> None:
        #appends the packet data as a JSON object to the log file
        with self.log_path.open("a", encoding="utf-8") as f:
            json.dump(data, f)
            f.write("\n")
            
    def _detect_protocol(self, data: dict[str, Any]) -> str:
        #detects the highest-level protocol present in the packet data
        if "tcp" in data:
            return "TCP"
        if "udp" in data:
            return "UDP"
        if "icmp" in data:
            return "ICMP"
        if "arp" in data:
            return "ARP"
        if "ipv4" in data or "ip" in data:
            return "IP"
        if "eth" in data or "ethernet" in data:
            return "ETH"
        if data.get("wifi"):
            return "802.11"
        return "UNKNOWN"
    
    
if __name__ == "__main__":
    demo_logger = PacketLogger(log_dir="logs", json_filename="demo_logger.jsonl")
    demo_logger.info("Starting standalone logger demo...")

    sample_packets = [
        {
            "src_ip": "127.0.0.1",
            "dst_ip": "127.0.0.1",
            "protocol": "TCP",
            "tcp": {"src_port": 4000, "dst_port": 9999, "flags": "S", "seq": 0},
            "payload_len": 0,
        },
        {
            "src_ip": "127.0.0.1",
            "dst_ip": "127.0.0.1",
            "protocol": "TCP",
            "tcp": {"src_port": 4002, "dst_port": 9999, "flags": "A", "seq": 300},
            "payload": "AMANDA_AVY_GIO_JACKSON_TCP_TESTING",
            "payload_len": 34,
        },
        {
            "src_ip": "127.0.0.1",
            "dst_ip": "127.0.0.1",
            "protocol": "UDP",
            "udp": {"src_port": 4000, "dst_port": 9999},
            "payload": "AMANDA_AVY_GIO_JACKSON_UDP_TESTING",
            "payload_len": 34,
        },
        {
            "src_ip": "192.168.1.10",
            "dst_ip": "192.168.1.1",
            "protocol": "ICMP",
            "icmp": {"type": 8, "code": 0},
            "payload_len": 32,
        },
    ]
    for _ in range(1):
        for pkt in sample_packets:
            demo_logger.log_packet(pkt)

    demo_logger.info(f"Demo complete. Output written to {demo_logger.log_path}")