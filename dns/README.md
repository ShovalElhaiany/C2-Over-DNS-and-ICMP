# DNS-Based Command & Control Framework

A lightweight **Command-and-Control (C2)** framework that tunnels communication over **DNS queries and responses**.
It consists of a **server** and multiple **clients** that exchange encoded data through legitimate-looking DNS traffic — allowing command execution, file transfer, and session management over port 53.

---

## 📦 Project Structure

```
.
├── client.py       # C2 client: registers, beacons, executes commands, uploads files
├── server.py       # C2 server: manages sessions, receives outputs, queues commands
├── protocol.py     # DNS packet crafting, encoding, fragmentation, reassembly
└── config.py       # Configuration constants (IPs, ports, domains, timeouts, etc.)
```

---

## 🧠 General Overview

This framework uses **DNS** as a covert communication channel.
Instead of opening a traditional socket connection, it embeds encoded control data into **DNS A-queries** and **TXT-responses**.

**Client responsibilities:**
- Register with the server to obtain a unique session ID
- Periodically beacon (heartbeat) to the server
- Receive and execute shell commands
- Send command outputs or files back, fragmented over multiple DNS queries

**Server responsibilities:**
- Listen for DNS queries from clients
- Assign session IDs and maintain active sessions
- Queue and dispatch commands
- Reassemble fragmented payloads and save transferred files

---

## ⚙️ Architecture Diagram

```
        ┌────────────────────┐
        │      Server        │
        │--------------------│
        │  DNS Listener      │
        │  Session Manager   │
        │  Command Queue     │
        │  File Receiver     │
        └────────┬───────────┘
                 ▲
                 │ DNS Query  (Command Output / File Transfer)
                 │ DNS Answer (Command / Heartbeat)
                 ▼
        ┌────────────────────┐
        │      Client        │
        │--------------------│
        │  Registration      │
        │  Beacon Loop       │
        │  Command Executor  │
        │  File Uploader     │
        └────────────────────┘
```

---

## 🔄 Communication Flow

### 1. **Registration Phase**
```
Client → Server : REGISTER (DNS Query, Flags=REGISTRATION)
Server → Client : SESSION_ID:<N> (DNS TXT Response)
```
- The client requests registration via a special DNS query.
- The server responds with a unique session ID encoded in the DNS response.

---

### 2. **Beaconing Phase**
```
Client → Server : BEACON (DNS Query)
Server → Client : HEARTBEAT (DNS TXT Response)
```
- The client periodically checks in using DNS queries.
- The server updates its session table with timestamps and availability.

---

### 3. **Command Execution**
```
Server queues a command for a specific session.

Client → Server : BEACON
Server → Client : <command>

Client executes:
  └─ runs command locally via subprocess
  └─ captures stdout/stderr

Client → Server : <command output> (fragmented DNS queries)
Server : reassembles and prints output
```

---

### 4. **File Transfer**
```
Server queues: "upload <path>"
Client reads file, base64-encodes, and sends:
  FILE_TRANSFER:<name>:<size>:<base64data>

Server decodes and saves to ./downloads/
```

---

## 🧩 Core Components

### `DNSClient`
Handles:
- Registration and session management
- Beacon scheduling and command polling
- Command execution with timeout handling
- Output fragmentation and transmission via DNS queries
- File reading and base64 transfer

### `DNSServer`
Handles:
- DNS query sniffing via Scapy
- Session registration and heartbeat tracking
- Command queueing and response dispatching
- Reassembly of fragmented data
- File decoding and saving
- Periodic cleanup of expired sessions

### `protocol.py`
Implements:
- Custom binary protocol (`MAGIC_BYTES | Session | Seq | Flags | Data`)
- Base32 DNS-safe encoding/decoding
- Fragmentation and reassembly logic
- Scapy-based packet creation for both queries and responses

### `config.py`
Contains runtime configuration:
- `SERVER_IP`, `DNS_PORT`, `DNS_SOURCE_PORT`, `DNS_DOMAIN`
- `BEACON_INTERVAL`, `TIMEOUT`, `SESSION_TIMEOUT`
- `SNIFF_INTERFACE`, `BIND_INTERFACE`

---

## 🧰 Installation Guide

### Requirements
- Python 3.10+
- [Scapy](https://scapy.net)
- Root privileges (required for raw DNS sniffing & socket binding)

### Install Dependencies
```bash
sudo apt install python3-pip
pip install scapy
```

---

## 🚀 Running the System

### 1. Configure Settings
Edit `config.py` to match your environment:
```python
SERVER_IP = "192.168.56.10"
DNS_DOMAIN = "c2.local"
BIND_INTERFACE = "0.0.0.0"
```

---

### 2. Start the Server
Run as root:
```bash
sudo python3 server.py
```

Example output:
```
[+] Starting DNS server...
Commands:
  list
  cmd <session> <command>
  upload <session> <file>
  quit
```

---

### 3. Start the Client
Run on another host (root required):
```bash
sudo python3 client.py
```

Example flow:
```
[+] Attempting to register with server at 192.168.56.10:53...
[+] Registration successful! Session ID: 1
[+] Starting beacon loop...
```

---

## 🖥️ CLI Commands (Server)

| Command | Description |
|----------|--------------|
| `list` | Show active client sessions |
| `cmd <sid> <command>` | Execute a shell command on the client |
| `upload <sid> <path>` | Request a file upload from the client |
| `quit` | Stop the server |

---

## 🧩 Example Workflow

1. Launch the server and client.
2. From the server terminal:
   ```
   > list
   Session 1: 192.168.56.20, last seen 2.1s ago
   > cmd 1 whoami
   > upload 1 /etc/hostname
   ```
3. The client executes commands and uploads requested files.
4. Downloaded files appear under `./downloads/`.

---

## 🧱 Technical Highlights

- Custom binary header for each payload:
  `MAGIC_BYTES | Session ID | Seq | Flags | Data`
- Base32 DNS-safe encoding for transport through DNS labels
- Fragmentation and reassembly to handle MTU constraints
- Thread-safe command and session management
- Graceful signal handling (Ctrl+C)
- Automatic iptables configuration (optional)
- Periodic cleanup of expired sessions

---

## ⚠️ Note

- Both client and server must be run as root for raw packet capture and sending.
