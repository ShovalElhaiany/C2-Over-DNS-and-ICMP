# ICMP-Based Command & Control Framework

A lightweight **Command-and-Control (C2)** framework that tunnels communication over ICMP packets.
It consists of a **server** and multiple **clients** that exchange data through ICMP Echo Requests/Replies — enabling command execution, file transfer, and session management without traditional TCP/UDP connections.

---

## 📦 Project Structure

```
.
├── client.py       # C2 client: registers, beacons, executes commands, uploads files
├── server.py       # C2 server: manages sessions, receives output, queues commands
├── protocol.py     # Low-level ICMP packet handling, packing, fragmentation, reassembly
└── config.py       # Configuration constants (IPs, timeouts, chunk size, etc.)
```

---

## 🧠 General Overview

This framework uses **ICMP (ping)** as its communication channel.
Instead of relying on sockets, it embeds encrypted or encoded data within ICMP packets.

**Client responsibilities:**
- Register with the server to obtain a unique session ID
- Periodically beacon (heartbeat) to the server
- Receive and execute shell commands
- Send command outputs or requested files back to the server

**Server responsibilities:**
- Listen for ICMP Echo Requests from clients
- Assign session IDs and maintain session tables
- Queue commands or file requests per client
- Reassemble fragmented payloads and save file transfers

---

## ⚙️ Architecture Diagram

```
        ┌────────────────────┐
        │      Server        │
        │--------------------│
        │  ICMP Listener     │
        │  Session Manager   │
        │  Command Queue     │
        │  File Receiver     │
        └────────┬───────────┘
                 ▲
                 │ ICMP Echo Request (Command Output / File)
                 │ ICMP Echo Reply   (Command / Heartbeat)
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
Client → Server : REGISTER (ICMP Echo Request, Flags=REGISTRATION)
Server → Client : SESSION_ID:<N> (ICMP Echo Reply)
```
- The client requests registration.
- The server responds with a unique session ID.

---

### 2. **Beaconing Phase**
```
Client → Server : BEACON (ICMP Echo Request)
Server → Client : HEARTBEAT (ICMP Echo Reply)
```
- The client periodically checks in.
- The server updates the session’s “last_seen” timestamp.

---

### 3. **Command Execution**
```
Server queues a command for the session.

Client → Server : BEACON
Server → Client : <command>

Client executes the command:
  └─ runs locally (via subprocess)
  └─ captures stdout/stderr

Client → Server : <command output> (fragmented if large)
Server : reassembles and prints output
```

---

### 4. **File Transfer**
```
Server queues: "upload <path>"
Client reads, base64-encodes, and sends:
  FILE_TRANSFER:<name>:<size>:<base64data>

Server decodes and saves to ./downloads/
```

---

## 🧩 Core Components

### `ICMPClient`
Handles:
- Session registration
- Beacon scheduling
- Command execution (via subprocess)
- Output fragmentation and delivery
- File reading and transfer (base64)

### `ICMPServer`
Handles:
- Listening for ICMP requests
- Assigning and tracking sessions
- Queuing and dispatching commands
- Receiving command outputs and files
- Cleaning expired sessions

### `protocol.py`
Implements:
- Custom ICMP payload format
- Header packing/unpacking
- Data fragmentation and reassembly
- Scapy-based packet creation and sending

### `config.py`
Contains runtime configuration:
- `SERVER_IP`, `LISTEN_INTERFACE`
- `BEACON_INTERVAL`, `TIMEOUT`
- `MAX_CHUNK_SIZE`, `SESSION_TIMEOUT`

---

## 🧰 Installation Guide

### Requirements
- Python 3.10+
- [Scapy](https://scapy.net)
- Root privileges (required for raw ICMP)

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
SERVER_IP = "192.168.1.10"
LISTEN_INTERFACE = "eth0"
```

---

### 2. Start the Server
Run as root:
```bash
sudo python3 server.py
```

Example output:
```
[+] Starting ICMP server...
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
[+] Attempting to register with server...
[+] Registration successful! Session ID: 1
[+] Starting beacon loop...
```

---

## 🖥️ CLI Commands (Server)
| Command | Description |
|----------|--------------|
| `list` | Show active client sessions |
| `cmd <sid> <command>` | Execute a shell command on client |
| `upload <sid> <path>` | Request file upload from client |
| `quit` | Stop the server |

---

## 🧩 Example Workflow

1. Launch the server and client.
2. From the server terminal:
   ```
   > list
   Session 1: 192.168.1.23, last seen 2.0s ago
   > cmd 1 whoami
   > upload 1 /etc/hostname
   ```
3. Observe responses and downloaded files in `./downloads`.

---

## 🧱 Technical Highlights

- Custom binary header: `MAGIC_BYTES | Session | Seq | Flags`
- Fragmented payloads to bypass ICMP MTU limits
- Reassembly logic with timeout cleanup
- Thread-safe session and command handling
- Graceful SIGINT shutdown
- Modular and easily extensible protocol layer

---

## ⚠️ Note

- Must be run with root privileges to send and sniff raw ICMP.

---
