# === Imports ===
import struct
from enum import IntFlag
from time import time
from typing import Callable, Dict, List, Optional, Tuple, Union

from scapy.all import ICMP, IP, Raw, send, sniff

# === Protocol constants ===
MAGIC_BYTES = b"\xde\xad"  # 2 bytes to identify our protocol
HEADER_SIZE = 11           # 2 (magic) + 4 (session) + 4 (seq) + 1 (flags)


# === Flags ===
class Flags(IntFlag):
    END          = 0x01  # 0b001 — End fragment: marks this chunk as the last fragment of a message/transfer -> triggers reassembly.
    ERROR        = 0x02  # 0b010 — Error: indicates the payload contains an error or the transfer failed (e.g., file read/exec error).
    REGISTRATION = 0x04  # 0b100 — Registration: client requests a SESSION_ID, server replies with SESSION_ID.


# ---------- small utils ----------

Payload = Union[bytes, str]


def _to_bytes(data: Payload) -> bytes:
    """Ensure input is bytes (utf-8 for str)."""
    return data.encode("utf-8") if isinstance(data, str) else data


# ============================================================== CLASSES ==============================================================


# ---------- sniffer ----------
class ICMPSniffer:
    """Simple ICMP packet sniffer with pluggable handlers."""

    def __init__(self, filter_str: str = "icmp", interface: Optional[str] = None):
        self.filter_str = filter_str
        self.interface = interface
        self.running = False
        self.packet_handlers: List[Callable] = []

    def add_handler(self, handler_func: Callable) -> None:
        """Register a packet handler."""
        self.packet_handlers.append(handler_func)

    def packet_callback(self, packet) -> None:
        """Internal dispatcher of captured packets."""
        for handler in self.packet_handlers:
            try:
                handler(packet)
            except Exception as e:
                print(f"[-] Handler error: {e}")

    def start_sniffing(self) -> None:
        """Blocking call: start sniffing until stop() is invoked."""
        self.running = True
        iface_msg = f" on interface {self.interface}" if self.interface else ""
        print(f"[+] Starting ICMP sniffer with filter: {self.filter_str}{iface_msg}")
        try:
            sniff(
                filter=self.filter_str,
                prn=self.packet_callback,
                iface=self.interface,
                stop_filter=lambda _: not self.running,
            )
        except Exception as e:
            print(f"[-] Sniffing error: {e}")

    def stop(self) -> None:
        """Signal the sniffer loop to stop."""
        self.running = False


# ---------- reassembly ----------
class PacketReassembler:
    """Reassemble fragments per session (with timeout)."""

    def __init__(self, timeout: int = 30):
        self.fragments: Dict[int, Dict[int, bytes]] = {}  # sid -> {seq: bytes}
        self.timeouts: Dict[int, float] = {}              # sid -> last ts
        self.timeout_duration = timeout

    def add_fragment(self, session_id: int, seq_num: int, flags: int, data: bytes) -> Optional[Union[str, bytes]]:
        """
        Add a fragment to buffer.
        Returns full reassembled data when end flag is seen, otherwise None.
        """
        now = time()
        self.fragments.setdefault(session_id, {})[seq_num] = data
        self.timeouts[session_id] = now

        if flags & Flags.END:
            return self._reassemble_session(session_id)
        return None

    def _reassemble_session(self, session_id: int) -> Optional[Union[str, bytes]]:
        """Concatenate ordered fragments and clear state."""
        if session_id not in self.fragments:
            return None

        frags = self.fragments.pop(session_id)
        self.timeouts.pop(session_id, None)

        data = b"".join(frags[i] for i in sorted(frags))
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            return data

    def cleanup_expired(self) -> None:
        """Drop sessions that exceeded timeout."""
        now = time()
        expired = [sid for sid, ts in list(self.timeouts.items()) if now - ts > self.timeout_duration]
        for sid in expired:
            self.fragments.pop(sid, None)
            self.timeouts.pop(sid, None)


# ============================================================== Protocol ==============================================================


# ---------- wire format (pack/unpack) ----------
def pack_data(session_id: int, seq_num: int, flags: int, data: Payload) -> bytes:
    """
    Pack data into custom protocol (header + payload):
    [2s Magic | >I Session | >I Seq | B Flags | Data...]
    """
    payload = _to_bytes(data)
    header = struct.pack(">2sIIB", MAGIC_BYTES, session_id, seq_num, flags)
    return header + payload


def unpack_data(raw_payload: bytes) -> Optional[Tuple[int, int, int, bytes]]:
    """
    Unpack custom protocol.
    Returns: (session_id, seq_num, flags, data) or None if invalid.
    """
    if len(raw_payload) < HEADER_SIZE:
        print(f"[-] Payload too short: {len(raw_payload)} bytes")
        return None
    try:
        magic, sid, seq, flg = struct.unpack(">2sIIB", raw_payload[:HEADER_SIZE])
        if magic != MAGIC_BYTES:
            print(f"[-] Invalid magic bytes: {magic.hex()} (expected: {MAGIC_BYTES.hex()})")
            return None
        return sid, seq, flg, raw_payload[HEADER_SIZE:]
    except Exception as e:
        print(f"[-] Error unpacking data: {e}")
        return None


# ---------- fragmentation ----------
def fragment_data(data: Payload, max_chunk_size: int):
    """
    Split data into chunks for transmission.
    Returns list of (chunk, is_last).
    """
    b = _to_bytes(data)
    # Ensure positive step even if max_chunk_size is small
    chunk_size = max(1, max_chunk_size - HEADER_SIZE)
    chunks = []
    for i in range(0, len(b), chunk_size):
        part = b[i:i + chunk_size]
        chunks.append((part, i + chunk_size >= len(b)))
    return chunks


# ================================================================ ICMP ================================================================


# ---------- ICMP packet builders ----------
def create_icmp_request(destination: str, identifier: int, sequence: int, payload: Payload = b""):
    """Build an ICMP Echo Request (type=8) with optional payload."""
    return IP(dst=destination) / ICMP(type=8, id=identifier, seq=sequence) / Raw(load=_to_bytes(payload))


def create_icmp_reply(destination: str, identifier: int, sequence: int, payload: Payload = b""):
    """Build an ICMP Echo Reply (type=0) with optional payload."""
    return IP(dst=destination) / ICMP(type=0, id=identifier, seq=sequence) / Raw(load=_to_bytes(payload))


# ---------- ICMP data extraction ----------
def extract_icmp_payload(icmp_packet) -> Optional[bytes]:
    """Extract ICMP payload bytes if present."""
    try:
        if icmp_packet.haslayer(ICMP) and icmp_packet.haslayer(Raw):
            return icmp_packet[Raw].load
        return None
    except Exception:
        return None


# ---------- sending & identification ----------
def send_icmp_packet(packet, verbose: bool = False) -> bool:
    """Send an ICMP packet using Scapy."""
    try:
        send(packet, verbose=verbose)
        return True
    except Exception as e:
        print(f"[-] Error sending packet: {e}")
        return False


def is_icmp_echo_request(packet) -> bool:
    """True if ICMP Echo Request (type=8)."""
    return packet.haslayer(ICMP) and packet[ICMP].type == 8


def is_icmp_echo_reply(packet) -> bool:
    """True if ICMP Echo Reply (type=0)."""
    return packet.haslayer(ICMP) and packet[ICMP].type == 0


def get_packet_info(packet) -> Optional[Dict[str, object]]:
    """Extract basic fields from an ICMP packet."""
    try:
        if packet.haslayer(ICMP) and packet.haslayer(IP):
            return {
                "src_ip": packet[IP].src,
                "dst_ip": packet[IP].dst,
                "icmp_type": packet[ICMP].type,
                "icmp_id": packet[ICMP].id,
                "icmp_seq": packet[ICMP].seq,
                "payload": extract_icmp_payload(packet),
            }
        return None
    except Exception:
        return None


# ======================================================================================================================================
