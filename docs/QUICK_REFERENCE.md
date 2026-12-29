# NetCrypt Quick Reference

## Quick Start Commands

### Setup (First Time)

```bash
# Backend
cd backend && python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env  # Edit with your settings

# Frontend
cd frontend && npm install

# Agent
cd agent && python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

### Running the System

```bash
# Terminal 1: Backend
cd backend && source venv/bin/activate
uvicorn app.main:app --reload

# Terminal 2: Frontend
cd frontend && npm run dev

# Terminal 3: Agent
cd agent && source venv/bin/activate
python agent_main.py
```

## Agent Commands

```bash
# Standard scan
python agent_main.py

# Scan types
python agent_main.py --crypto-only
python agent_main.py --network-only
python agent_main.py --host-only

# Options
python agent_main.py --no-submit              # Local only
python agent_main.py --port-range 1-1000      # Custom ports
python agent_main.py --admin-url URL --api-key KEY
```

## URLs

- Frontend Dashboard: `http://localhost:3000`
- Backend API: `http://localhost:8000`
- API Documentation: `http://localhost:8000/docs`
- Health Check: `http://localhost:8000/health`

## File Locations

### Reports
- Agent reports: `agent/reports/*.pdf` and `*.json`
- Agent database: `agent/agent_data.db`

### Logs
- Backend: Terminal output
- Frontend: Browser console (F12)
- Agent: Terminal output

### Configuration
- Backend: `backend/.env`
- Frontend: `frontend/.env` (optional)
- Agent: Command-line arguments

## Risk Levels

- 🔴 **Critical**: Fix immediately (expired certs, FTP, Telnet, EOL OS)
- 🟠 **High**: Fix within days (weak TLS, exposed DBs, old software)
- 🟡 **Medium**: Fix within weeks (expiring certs, minor misconfigs)
- 🔵 **Low**: Fix during maintenance (info disclosure)
- ⚪ **Info**: Consider improvements (recommendations)

## Common Vulnerabilities

### Cryptographic
- Expired certificates
- Weak algorithms (MD5, SHA-1, 3DES, RC4)
- Small key sizes (RSA < 2048)
- Old TLS (SSLv3, TLS 1.0/1.1)
- Self-signed certificates

### Network
- Unencrypted services (FTP:21, Telnet:23, HTTP:80)
- Exposed databases (MySQL:3306, PostgreSQL:5432, MongoDB:27017)
- Weak WiFi (WEP, WPA, Open)
- No firewall
- Open ports

### Host
- End-of-life OS
- Outdated software
- Insecure services running
- Misconfigurations (SMBv1, no updates)
- Weak access controls

## Troubleshooting

### Backend won't start
```bash
# Check MySQL is running
sudo systemctl status mysql  # Linux
brew services list  # macOS

# Verify .env settings
cat backend/.env

# Check Python version
python --version  # Need 3.9+
```

### Frontend errors
```bash
# Clear and reinstall
rm -rf node_modules package-lock.json
npm install

# Check API connection
curl http://localhost:8000/health
```

### Agent issues
```bash
# Install nmap
brew install nmap  # macOS
sudo apt-get install nmap  # Linux

# Check connectivity
curl http://localhost:8000/health

# Run without admin server
python agent_main.py --no-submit
```

### Permission errors
```bash
# Some scans need privileges
sudo python agent_main.py  # Use with caution
# Or run as regular user (skips privileged checks)
```

## Database Operations

### MySQL Commands
```bash
# Connect
mysql -u root -p

# View data
USE netcrypt;
SHOW TABLES;
SELECT COUNT(*) FROM vulnerabilities;
SELECT risk_level, COUNT(*) FROM vulnerabilities GROUP BY risk_level;

# Reset (careful!)
DROP DATABASE netcrypt;
CREATE DATABASE netcrypt;
```

### Agent SQLite
```bash
# Query local database
sqlite3 agent/agent_data.db
.tables
SELECT COUNT(*) FROM vulnerabilities;
SELECT * FROM scans ORDER BY scan_completed_at DESC LIMIT 5;
```

## API Quick Reference

### Dashboard
```bash
GET /api/v1/dashboard/overview
GET /api/v1/dashboard/recent-scans?limit=10
GET /api/v1/dashboard/critical-vulnerabilities?limit=20
GET /api/v1/dashboard/agent-health
```

### Agents
```bash
GET /api/v1/agents
GET /api/v1/agents/{agent_id}
POST /api/v1/agents/register
DELETE /api/v1/agents/{agent_id}
```

### Scans
```bash
GET /api/v1/scans?agent_id={id}&limit=100
GET /api/v1/scans/{scan_id}
POST /api/v1/scans/submit
DELETE /api/v1/scans/{scan_id}
```

### Vulnerabilities
```bash
GET /api/v1/vulnerabilities?risk_level=critical&category=crypto
GET /api/v1/vulnerabilities/{vuln_id}
GET /api/v1/vulnerabilities/stats/by-risk-level
GET /api/v1/vulnerabilities/stats/by-category
```

## Port Reference

### Insecure Ports (Critical)
- 21: FTP (use SFTP/FTPS)
- 23: Telnet (use SSH)
- 69: TFTP (use SFTP)

### Insecure Ports (High)
- 80: HTTP (use HTTPS:443)
- 110: POP3 (use POP3S:995)
- 143: IMAP (use IMAPS:993)

### Should Not Be Public
- 22: SSH (use VPN/IP restrictions)
- 3306: MySQL (bind to localhost)
- 5432: PostgreSQL (bind to localhost)
- 6379: Redis (bind to localhost)
- 27017: MongoDB (bind to localhost)

## Remediation Quick Actions

### Fix Expired Certificate
```bash
# Get new cert from Let's Encrypt
certbot certonly --standalone -d yourdomain.com
```

### Disable TLS 1.0/1.1
```nginx
# Nginx
ssl_protocols TLSv1.2 TLSv1.3;

# Apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
```

### Disable SMBv1 (Windows)
```powershell
Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol
```

### Enable Firewall
```bash
# Linux (ufw)
sudo ufw enable
sudo ufw default deny incoming
sudo ufw default allow outgoing

# macOS
sudo pfctl -e

# Windows
netsh advfirewall set allprofiles state on
```

### Update Software
```bash
# macOS
brew update && brew upgrade

# Ubuntu/Debian
sudo apt update && sudo apt upgrade

# CentOS/RHEL
sudo yum update
```

## Support

- Setup Guide: `docs/SETUP_GUIDE.md`
- Usage Guide: `docs/USAGE_GUIDE.md`
- Architecture: `docs/ARCHITECTURE.md`
- Main README: `README.md`
