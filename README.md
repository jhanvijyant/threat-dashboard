# Threat Intelligence Dashboard

Real-time network threat detection and visualization tool built 
with Python, Flask, Scapy, and React.

## Features
- Live packet capture using Scapy
- Rule-based detection: port scans, SYN floods, DNS tunneling
- ML anomaly detection using Isolation Forest
- MITRE ATT&CK framework mapping
- Real-time React dashboard with charts
- REST API with Flask

## Tech Stack
Python · Flask · Scapy · scikit-learn · React · Recharts

## Detection Rules
| Threat | MITRE ID | Severity |
|--------|----------|----------|
| Port Scan | T1046 | HIGH |
| SYN Flood | T1498 | CRITICAL |
| DNS Tunneling | T1071.004 | MEDIUM |
| ML Anomaly | T1059 | LOW |

## Setup
```bash
git clone https://github.com/YOURUSERNAME/threat-dashboard
cd threat-dashboard
python3 -m venv venv
source venv/bin/activate
pip install flask flask-cors scapy scikit-learn pandas fpdf2
sudo venv/bin/python app.py
```

## Screenshots
![Dashboard]("C:\Users\jhanv\Downloads\kali-linux-2024.4-virtualbox-amd64\kali-linux-2024.4-virtualbox-amd64\dashboard.png")

## Author
Jhanvi Jyant — VIT Bhopal Cybersecurity & Digital Forensics

