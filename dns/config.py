"""
Configuration for DNS-based C2 system.
All variable names are preserved for compatibility with existing imports.
"""

from typing import Final

# --- Network ---
SERVER_IP: Final[str] = "<SERVER_IP>"  # C2 server IP
DNS_PORT: Final[int] = 53               # Destination port on server
DNS_SOURCE_PORT: Final[int] = 53535      # Source port used by client queries
SNIFF_INTERFACE: Final[str] = None  # Interface to sniff on (None => all)
BIND_INTERFACE: Final[str] = "0.0.0.0"  # Interface address to bind DNS server

# --- Timings ---
BEACON_INTERVAL: Final[int] = 10         # Seconds between client beacons
TIMEOUT: Final[int] = 30                 # Seconds to wait for responses

# --- Protocol ---
DNS_DOMAIN: Final[str] = "c2.local"  # Base domain for DNS C2


# --- Session management ---
SESSION_TIMEOUT: Final[int] = 300        # Seconds before a session expires

# Explicit export list for 'from config import *'
__all__ = [
    "SERVER_IP",
    "DNS_PORT",
    "DNS_SOURCE_PORT",
    "SNIFF_INTERFACE",
    "BIND_INTERFACE",
    "BEACON_INTERVAL",
    "TIMEOUT",
    "DNS_DOMAIN",
    "SESSION_TIMEOUT",
]
