# === Imports ===
import base64
import random
import struct
from enum import IntFlag
from time import time
from typing import Callable, Dict, List, Optional, Tuple, Union

from scapy.all import DNS, DNSQR, DNSRR, IP, UDP, send, sniff

from config import DNS_DOMAIN

# === Protocol constants ===
MAGIC_BYTES = b"\xde\xad"  # 2 bytes to identify our protocol
HEADER_SIZE = 11           # 2 (magic) + 4 (session) + 4 (seq) + 1 (flags)


# === Flags ===
class Flags(IntFlag):
    END          = 0x01  # 0b001 — End fragment: marks this chunk as the last fragment of a message/transfer -> triggers reassembly.
    ERROR        = 0x02  # 0b010 — Error: indicates the payload contains an error or the transfer failed (e.g., file read/exec error).
    REGISTRATION = 0x04  # 0b100 — Registration: client requests a SESSION_ID, server replies with SESSION_ID.


# === DNS limits ===
MAX_LABEL_LENGTH = 63
MAX_DOMAIN_LENGTH = 253
MAX_QUERY_SAFE_LENGTH = 200  # Conservative limit for total query



# ---------- small utils ----------

Payload = Union[bytes, str]


def _to_bytes(data: Payload) -> bytes:
    """Ensure input is bytes (utf-8 for str)."""
    return data.encode("utf-8") if isinstance(data, str) else data


def _chunk(string: str, number: int) -> List[str]:
    """Split string into fixed-size chunks of length number."""
    return [string[i:i + number] for i in range(0, len(string), number)]

# ============================================================== CLASSES ==============================================================


# ---------- sniffer ----------
class DNSSniffer:
    """Simple DNS packet sniffer with pluggable handlers."""

    def __init__(self, filter_str: str = "udp and port 53", interface: Optional[str] = None):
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
        print(f"[+] Starting DNS sniffer with filter: {self.filter_str}{iface_msg}")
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

def fragment_data(data: Payload, max_chunk_size: Optional[int] = None) -> List[Tuple[bytes, bool]]:
    """
    Split data into chunks for transmission.
    Returns list of (chunk, is_last).
    """
    b = _to_bytes(data)
    size = max_chunk_size or calculate_max_payload_size(DNS_DOMAIN)
    return [(b[i:i + size], i + size >= len(b)) for i in range(0, len(b), size)]

# ================================================================ DNS ================================================================


# ---------- DNS-safe encode/decode (Base32) ----------
def encode_dns_safe(data: Payload) -> str:
    """Base32 encode (no padding) and lower-case for DNS safety."""
    enc = base64.b32encode(_to_bytes(data)).decode("ascii").rstrip("=")
    return enc.lower()


def decode_dns_safe(enc: str) -> Optional[bytes]:
    """Decode Base32 with inferred padding, returns None on error."""
    try:
        enc_up = enc.upper()
        pad = (8 - (len(enc_up) % 8)) % 8
        if pad:
            enc_up += "=" * pad
        return base64.b32decode(enc_up, casefold=True)
    except Exception as e:
        print(f"[-] Decode error: {e}")
        print(f"[-] Encoded data was: {enc}")
        return None


# ---------- MTU / payload sizing ----------
def calculate_max_payload_size(base_domain: str) -> int:
    """
    Compute maximum raw bytes that fit into DNS query after Base32 expansion.
    Uses a safety margin and 60-char labels (under 63 limit).
    """
    avail = MAX_QUERY_SAFE_LENGTH - len(base_domain) - 10  # safety headroom
    max_labels = max(avail // 60, 0)
    max_encoded_chars = max_labels * 60
    max_raw = int(max_encoded_chars * 5 / 8)  # Base32 ratio 8/5 -> inverse 5/8
    return max(max_raw - HEADER_SIZE - 5, 50)  # keep minimum useful size


# ---------- DNS packet builders ----------
def create_dns_query(domain: str, qtype: str = "A", encoded_data: str = "", dst_ip: str = "8.8.8.8"):
    """Craft a DNS query; data is embedded as subdomain labels."""
    if encoded_data:
        labels = _chunk(encoded_data, 60)  # safe under 63
        qname = ".".join(labels + [domain])

        if len(qname) > MAX_DOMAIN_LENGTH:
            # Truncate by keeping labels that still fit
            safe, cur = [], len(domain) + 1  # + dot
            for lbl in labels:
                nxt = cur + len(lbl) + 1
                if nxt <= MAX_DOMAIN_LENGTH:
                    safe.append(lbl)
                    cur = nxt
                else:
                    break
            qname = ".".join(safe + [domain]) if safe else domain
    else:
        qname = domain

    return (
        IP(dst=dst_ip)
        / UDP(dport=53)
        / DNS(id=random.randint(1, 65535), qd=DNSQR(qname=qname, qtype=qtype))
    )


def create_dns_response(query_packet, answer_data: Payload = ""):
    """Build a DNS response with encoded data in a TXT record."""
    dns = query_packet[DNS]
    qname = dns.qd.qname.decode("utf-8")
    txt = encode_dns_safe(answer_data) if answer_data else ""
    rrname = DNS_DOMAIN

    return (
        IP(dst=query_packet[IP].src)
        / UDP(sport=query_packet[UDP].dport, dport=query_packet[UDP].sport)
        / DNS(
            id=dns.id,
            qr=1,  # response
            aa=1,  # authoritative
            qd=DNSQR(qname=qname, qtype="A"),  # echo original qname
            an=DNSRR(rrname=rrname, type="TXT", ttl=1, rdata=txt),
        )
    )


# ---------- DNS data extraction ----------
def extract_encoded_data_from_query(dns_packet) -> Optional[bytes]:
    """Pull embedded Base32 data from query subdomain (before base domain)."""
    try:
        if not (dns_packet.haslayer(DNS) and dns_packet[DNS].qd):
            return None

        qname = dns_packet[DNS].qd.qname.decode("utf-8").rstrip(".")
        parts = qname.split(".")
        if len(parts) < 2:
            return None

        base_parts = DNS_DOMAIN.split(".")
        if len(parts) >= len(base_parts) and parts[-len(base_parts):] == base_parts:
            enc_parts = parts[:-len(base_parts)]
        else:
            enc_parts = parts[:-1]

        enc = "".join(enc_parts)
        return decode_dns_safe(enc) if enc else None
    except Exception as e:
        print(f"[-] Error extracting data from query: {e}")
        return None


def extract_encoded_data_from_response(dns_packet) -> Optional[bytes]:
    """Pull encoded TXT data from DNS response and decode."""
    try:
        if not (dns_packet.haslayer(DNS) and dns_packet[DNS].an):
            return None

        rdata = dns_packet[DNS].an.rdata
        if isinstance(rdata, list):
            txt = "".join((x.decode("utf-8") if isinstance(x, bytes) else str(x)) for x in rdata)
        elif isinstance(rdata, bytes):
            txt = rdata.decode("utf-8")
        else:
            txt = str(rdata)

        return decode_dns_safe(txt) if txt else None
    except Exception as e:
        print(f"[-] Error extracting data from response: {e}")
        print(f"[-] rdata was: {dns_packet[DNS].an.rdata if dns_packet.haslayer(DNS) and dns_packet[DNS].an else 'None'}")
        return None


# ---------- sending & identification ----------
def send_dns_packet(packet, verbose: bool = False) -> bool:
    """Send a DNS packet using Scapy."""
    try:
        send(packet, verbose=verbose)
        return True
    except Exception as e:
        print(f"[-] Error sending packet: {e}")
        return False


def is_dns_query(packet) -> bool:
    """True if DNS query."""
    return packet.haslayer(DNS) and packet.haslayer(UDP) and packet[DNS].qr == 0


def is_dns_response(packet) -> bool:
    """True if DNS response."""
    return packet.haslayer(DNS) and packet.haslayer(UDP) and packet[DNS].qr == 1


def get_dns_packet_info(packet) -> Optional[Dict[str, Union[str, int, bool]]]:
    """Extract basic fields from a DNS packet."""
    try:
        if packet.haslayer(DNS) and packet.haslayer(UDP):
            return {
                "src_ip": packet[IP].src,
                "dst_ip": packet[IP].dst,
                "src_port": packet[UDP].sport,
                "dst_port": packet[UDP].dport,
                "dns_id": packet[DNS].id,
                "is_query": packet[DNS].qr == 0,
                "query_name": packet[DNS].qd.qname.decode("utf-8").rstrip(".") if packet[DNS].qd else None,
            }
        return None
    except Exception:
        return None


# ======================================================================================================================================
