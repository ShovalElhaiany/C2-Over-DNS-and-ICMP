# 🛰️ C2 Over DNS & ICMP  
*Two covert Command-and-Control implementations written in Python.*

This repository contains two different C2 systems developed during Infinity Labs’ **Cyber Research** program.  
Each C2 implements a full communication channel between client and server over a covert or non-traditional protocol:

- **DNS-based C2**
- **ICMP-based C2**

Both implementations demonstrate techniques used in red-team operations, malware communication, network research, and protocol abuse studies.

Each project resides in its own folder and includes its own `README.md` describing the protocol design, packet format, and usage instructions.

---

## 📁 Project Structure

```

.
├── dns/      # C2 over DNS
│   ├── client.py
│   ├── server.py
│   ├── protocol.py
│   ├── config.py
│   └── README.md

└── icmp/     # C2 over ICMP (echo / echo-reply channel)
├── client.py
├── server.py
├── protocol.py
├── config.py
└── README.md

```

---

## 🧩 Overview of Both C2 Systems

### 🟦 DNS C2
Implements a covert C2 channel over DNS queries and responses.  
Typical flow:
1. Client encodes commands into DNS queries  
2. Server parses and extracts the hidden payload  
3. Server responds with encoded output inside DNS resource records  
4. DNS traffic blends in with normal network behavior  

Used concepts:
- DNS query crafting  
- Base encoding  
- Custom payload packing (defined in `protocol.py`)  
- Bypassing common firewalls due to DNS ubiquity  

---

### 🟩 ICMP C2
Implements a C2 channel using **ICMP echo-request / echo-reply** packets.  
Typical flow:
1. Client embeds encrypted or encoded commands inside the ICMP payload  
2. Server listens for ICMP packets, extracts and processes commands  
3. Replies are encoded back into ICMP echo-replies  

Used concepts:
- Raw sockets  
- Packet crafting  
- Covert channels using ICMP  
- Simple command execution  

---

## 🎯 What You Learn From This Project

✔ Covert communication channels  
✔ Implementing C2 infrastructure  
✔ DNS tunneling concepts  
✔ ICMP data exfiltration  
✔ Packet crafting & parsing  
✔ Protocol abuse for research  
✔ Building modular client/server architectures  
✔ Real cyber-offensive techniques (for research, not misuse)  

---

## ⚠️ Legal Disclaimer
These projects are provided **strictly for educational and research purposes**.  
Do **not** use them on networks without explicit authorization.  
Misuse may violate cybercrime laws.

---

## 📬 About the Project
Written as part of the **Infinity Labs Cyber Research Program**, focusing on:

- Networking internals  
- Offense-oriented security  
- Protocol manipulation  
- Python scripting for red-team tools  

Each C2 system includes:
- `client.py` — The agent  
- `server.py` — The controller  
- `protocol.py` — Message format, encoding & decoding  
- `config.py` — Configurable parameters  
- `README.md` — Protocol description & usage  
```

