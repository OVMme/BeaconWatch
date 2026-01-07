# BeaconWatch – Beaconing & C2 Detection Tool (MVP)

**BeaconWatch** is a lightweight cybersecurity tool designed to detect  
**periodic outgoing connections (beaconing)** commonly used by:

- Malware  
- Remote Access Trojans (RATs)  
- Command & Control (C2) frameworks  
- Backdoors  
- Persistence implants  

Attackers often make a tiny network request every few seconds/minutes  
to check in with their C2 server.  
**BeaconWatch helps you detect these hidden patterns automatically.**

---

## 🚀 Features

### ✅ 1. Outgoing Connection Monitoring  
- Tracks all outbound network connections  
- Captures PID, process name, remote IP, and port  
- Logs every new connection event

### ✅ 2. Beacon Pattern Detection  
Detects suspicious periodic intervals such as:

- Every 10 seconds  
- Every 30 seconds  
- Every 60 seconds  
- Or fixed intervals with slight jitter  

Using timestamps + interval analysis, BeaconWatch calculates a  
**Periodicity Score (0–100)**.

### ✅ 3. Risk Scoring  
Each suspicious connection is scored based on:

- Beacon periodicity  
- Uncommon ports  
- Number of repeated events  
- Process behavior

> Output includes a final **Risk Score (0–100)**.

### ✅ 4. Lightweight & OS-friendly  
- Runs on Windows / Linux / macOS  
- Only dependency: `psutil`  
- No admin rights required for basic monitoring (recommended for full visibility)

---

## 📦 Installation

### **Install psutil**
```bash
pip install psutil


---


### Clone the repository

git clone https://github.com/OVMme/BeaconWatch.git
cd BeaconWatch


### Run

python beaconwatch.py


---


### 🕹️ Usage

Basic (5 minutes monitoring)
- python beaconwatch.py

Infinite monitoring until Ctrl+C
- python beaconwatch.py -d 0

Lower sensitivity (needs more events)
- python beaconwatch.py -m 6 --periodicity 70

Disable logging
- python beaconwatch.py --no-log

Custom log path
- python beaconwatch.py --log-file logs/output.csv


---

### 📂 Project Structure
BeaconWatch/
│
├── beaconwatch.py           
├── reports/
│   └── beaconwatch_log.csv  

└── README.md
