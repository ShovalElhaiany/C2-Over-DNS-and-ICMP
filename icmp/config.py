"""
Configuration for ICMP-based C2 system.
All variable names are preserved for compatibility with existing imports.
"""

from typing import Final

# --- Network ---
SERVER_IP: Final[str] = "<SERVER_IP>"  # C2 server IP
LISTEN_INTERFACE: Final[str] = "<LISTEN_INTERFACE>"  # Server interface to listen on (None => all)

# --- Timings ---
BEACON_INTERVAL: Final[int] = 10         # Seconds between client beacons
TIMEOUT: Final[int] = 30                 # Seconds to wait for responses

# --- Protocol ---
MAX_CHUNK_SIZE: Final[int] = 1024        # Max bytes of data per ICMP packet
ICMP_ID_BASE: Final[int] = 12345         # Base ICMP identifier

# --- Session management ---
SESSION_TIMEOUT: Final[int] = 300        # Seconds before a session expires

# Explicit export list for 'from config import *'
__all__ = [
    "SERVER_IP",
    "LISTEN_INTERFACE",
    "BEACON_INTERVAL",
    "TIMEOUT",
    "MAX_CHUNK_SIZE",
    "ICMP_ID_BASE",
    "SESSION_TIMEOUT",
]
