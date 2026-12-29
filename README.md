# NetCrypt - Network Vulnerability Scanner

A comprehensive network vulnerability scanner for detecting cryptographic weaknesses, host vulnerabilities, and network security issues.

## Architecture

This project implements an agent-based architecture:
- **Agents**: Run on endpoint devices, perform local scanning and analysis
- **Admin Dashboard**: Central server for collecting, aggregating, and visualizing results

## Components

### Backend (FastAPI)
- RESTful API for agent communication
- Central MySQL database
- Report aggregation and storage

### Frontend (React + Tailwind CSS)
- Dashboard for vulnerability visualization
- Real-time monitoring
- Report management

### Agent
- Local scanning modules (crypto, host, network)
- Built-in analyzer with knowledge base
- SQLite local storage
- JSON/PDF report generation

## Project Structure

```
├── backend/          # FastAPI admin server
├── frontend/         # React dashboard
├── agent/            # Agent software for endpoints
├── shared/           # Shared schemas and knowledge base
└── docs/             # Documentation
```

## Security Notice

⚠️ **IMPORTANT**: This tool is for educational purposes and authorized security testing only.
- Only scan networks you own or have explicit permission to test
- Unauthorized network scanning is illegal in most jurisdictions
- Use responsibly in lab environments or with proper authorization

## Setup Instructions

### Backend Setup
```bash
cd backend
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

### Frontend Setup
```bash
cd frontend
npm install
npm start
```

### Agent Setup
```bash
cd agent
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python agent_main.py
```

## Features

### Vulnerability Detection
1. **Crypto Risks**
   - Weak encryption algorithms (RSA ≤ 2048, SHA-1, MD5)
   - Expired or weak certificates
   - Poor TLS/SSH configurations
   - Missing PQC support
   - **Post-Quantum Analysis**:
       - Detects RSA/ECC/DH algorithms during SSL handshake
       - Analyzes vulnerability to Shor's Algorithm
       - Provides NIST-approved recommendations (e.g., ML-KEM)

2. **Host Risks**
   - Outdated software and libraries
   - Misconfigurations
   - Weak access controls

3. **Network Risks**
   - Unencrypted services (HTTP, FTP, Telnet)
   - WiFi vulnerabilities (WEP/WPA)
   - Open ports and rogue services
   - Weak firewall rules

## PQC Detection Mechanism

### How it works
The agent performs an active `ssl` handshake with open ports (e.g., 443, 8443).
1.  **Extracts Cipher Suite**: Retrieves the negotiated encryption algorithm (e.g., `ECDHE-RSA-AES256-GCM`).
2.  **Backend Analysis**: The Admin Server's `PQCAnalyzer` parses this string.
3.  **Risk Assessment**:
    - **Vulnerable**: Algorithms relying on Integer Factorization (RSA) or Discrete Log (ECC, DH) are flagged.
    - **Assessment**: Alerts user to "Quantum Vulnerable" status.
4.  **Frontend**: Displays a popup explaining *why* it is vulnerable (Shor's Algorithm) and suggests alternatives.

### Required Ports
For this detection to work, the target machine must have SSL/TLS services running on standard ports:
- **443** (HTTPS)
- **8443** (Alt HTTPS)
- **993/995** (Secure Email)
- **3389** (RDP)

## License

Educational Use Only - University Assignment
