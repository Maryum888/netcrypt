# NetCrypt Usage Guide

Comprehensive guide for using the NetCrypt Network Vulnerability Scanner.

## Overview

NetCrypt is an agent-based vulnerability scanner that detects:
- **Cryptographic vulnerabilities**: Weak certs, algorithms, TLS configs
- **Host vulnerabilities**: Outdated software, misconfigurations
- **Network vulnerabilities**: Insecure services, open ports, weak WiFi

## Quick Start

### 1. Start the System

```bash
# Terminal 1: Backend
cd backend && source venv/bin/activate
uvicorn app.main:app --reload

# Terminal 2: Frontend
cd frontend
npm run dev

# Terminal 3: Agent
cd agent && source venv/bin/activate
python agent_main.py
```

### 2. Access Dashboard

Open browser: `http://localhost:3000`

### 3. View Results

- **Dashboard**: Overall statistics and recent findings
- **Agents**: View all registered agents
- **Scans**: Browse scan history
- **Vulnerabilities**: Filter and search vulnerabilities

## Agent Usage

### Basic Scan

Run a standard scan that checks everything:

```bash
python agent_main.py
```

This will:
1. Register agent with admin server
2. Scan for crypto vulnerabilities (SSL/TLS, SSH)
3. Scan for network vulnerabilities (ports, services, firewall)
4. Scan for host vulnerabilities (OS, software, configs)
5. Analyze findings against knowledge base
6. Generate JSON and PDF reports
7. Submit results to admin server

### Scan Types

#### Crypto-Only Scan

Scan only cryptographic configurations:

```bash
python agent_main.py --crypto-only
```

Detects:
- Expired or expiring certificates
- Weak signature algorithms (MD5, SHA-1)
- Weak key sizes (RSA < 2048)
- Deprecated TLS versions (SSLv3, TLS 1.0/1.1)
- Self-signed certificates
- Weak SSH algorithms

#### Network-Only Scan

Scan only network vulnerabilities:

```bash
python agent_main.py --network-only
```

Detects:
- Insecure services (FTP, Telnet, HTTP)
- Open ports
- Exposed databases (MySQL, PostgreSQL, Redis, MongoDB)
- Firewall status
- WiFi security (WEP, WPA, Open networks)

#### Host-Only Scan

Scan only host system:

```bash
python agent_main.py --host-only
```

Detects:
- End-of-life operating systems
- Outdated software packages
- Running insecure services
- System misconfigurations
- Weak access controls

### Advanced Options

#### Custom Port Range

Scan specific port range:

```bash
# Scan common ports
python agent_main.py --port-range 1-1000

# Scan all ports (slow!)
python agent_main.py --port-range 1-65535

# Scan specific ports
python agent_main.py --port-range 80,443,8080,8443
```

#### Local Scan Only

Run scan without submitting to admin server:

```bash
python agent_main.py --no-submit
```

Results will be saved locally in:
- `agent/agent_data.db` - SQLite database
- `agent/reports/` - JSON and PDF reports

#### Custom Admin Server

Connect to different admin server:

```bash
python agent_main.py \
  --admin-url https://admin.company.com \
  --api-key your-secure-api-key
```

## Dashboard Usage

### Dashboard View

The main dashboard shows:

1. **Statistics Cards**
   - Total agents and their status
   - Total scans and recent activity
   - Total vulnerabilities by severity
   - Overall security score

2. **Pie Chart**: Vulnerabilities by risk level
   - Critical (red)
   - High (orange)
   - Medium (yellow)
   - Low (blue)
   - Info (gray)

3. **Bar Chart**: Vulnerabilities by category
   - Cryptographic
   - Host
   - Network

4. **Recent Scans Table**
   - Latest 5 scans
   - Agent information
   - Scan time and duration
   - Vulnerability counts

5. **Critical Vulnerabilities List**
   - High and critical findings
   - Affected resources
   - Agent information

### Agents View

View and manage scanning agents:

- **Status Indicators**
  - Green: Online
  - Blue: Currently scanning
  - Gray: Offline

- **Agent Information**
  - Hostname and IP address
  - Last seen timestamp
  - Total scans completed

### Scans View

Browse all scan results:

- Filter by agent
- View scan timeline
- See vulnerability counts
- Click for detailed results

### Vulnerabilities View

Filter and search vulnerabilities:

1. **Filter by Risk Level**
   - Critical
   - High
   - Medium
   - Low
   - Info

2. **Filter by Category**
   - Cryptographic
   - Host
   - Network

3. **View Details**
   - Full description
   - Affected resources
   - CVE/CWE references
   - Remediation steps

## Report Interpretation

### Risk Levels

#### Critical
- **Definition**: Exploitable vulnerabilities with severe impact
- **Examples**:
  - Expired certificates
  - Extremely weak keys (< 1024 bit)
  - End-of-life OS
  - Unencrypted services (FTP, Telnet)
- **Action**: Fix immediately

#### High
- **Definition**: Serious vulnerabilities that should be addressed urgently
- **Examples**:
  - Weak TLS versions (1.0, 1.1)
  - Weak certificates (2048-bit RSA)
  - Outdated software
  - Exposed databases
- **Action**: Fix within days

#### Medium
- **Definition**: Vulnerabilities that reduce security posture
- **Examples**:
  - Expiring soon certificates (< 30 days)
  - Missing security features
  - Non-critical misconfigurations
- **Action**: Fix within weeks

#### Low
- **Definition**: Minor issues that should be addressed
- **Examples**:
  - Information disclosure
  - Minor configuration issues
- **Action**: Fix during regular maintenance

#### Info
- **Definition**: Informational findings
- **Examples**:
  - Security recommendations
  - Best practices
- **Action**: Consider for security improvements

### Vulnerability Categories

#### Cryptographic
Weaknesses in encryption, certificates, and secure communication:
- Weak encryption algorithms
- Weak key sizes
- Certificate issues
- TLS/SSH misconfigurations

#### Host
System-level vulnerabilities:
- Outdated operating systems
- Outdated software
- System misconfigurations
- Weak access controls

#### Network
Network-level vulnerabilities:
- Unencrypted services
- Open ports
- Exposed services
- Firewall issues
- WiFi security

## Best Practices

### Scanning Schedule

1. **Initial Scan**
   - Run comprehensive scan
   - Review all findings
   - Prioritize remediation

2. **Regular Scans**
   - Weekly: Quick crypto scans
   - Monthly: Full system scans
   - After changes: Verify configurations

3. **Continuous Monitoring**
   - Run agent on schedule (cron/Task Scheduler)
   - Monitor dashboard for new findings
   - Track remediation progress

### Remediation Workflow

1. **Triage**
   - Review critical and high findings first
   - Verify findings are accurate
   - Assess business impact

2. **Plan**
   - Group related vulnerabilities
   - Plan remediation steps
   - Schedule maintenance windows

3. **Fix**
   - Apply fixes in test environment first
   - Verify fixes don't break functionality
   - Deploy to production

4. **Verify**
   - Run scan again
   - Verify vulnerabilities are resolved
   - Document changes

### Reporting

1. **Export Reports**
   - PDF reports for management
   - JSON reports for automation
   - CSV exports for spreadsheets

2. **Track Trends**
   - Monitor vulnerability trends
   - Track time to remediation
   - Measure security improvements

3. **Documentation**
   - Document false positives
   - Record exceptions/waivers
   - Maintain compliance records

## Security Recommendations

### Critical Actions

1. **Replace Weak Encryption**
   - Use TLS 1.2 or 1.3 only
   - Use RSA 3072+ or ECC 256+
   - Use SHA-256 or better

2. **Update Systems**
   - Apply security patches
   - Upgrade end-of-life systems
   - Keep software current

3. **Secure Services**
   - Replace insecure protocols (FTP→SFTP, Telnet→SSH, HTTP→HTTPS)
   - Close unnecessary ports
   - Use encryption everywhere

4. **Fix Configurations**
   - Enable firewalls
   - Disable SMBv1
   - Use strong WiFi security (WPA2/WPA3)

### Defense in Depth

1. **Network Layer**
   - Firewall rules
   - Network segmentation
   - VPN for remote access

2. **Host Layer**
   - Endpoint protection
   - Patch management
   - Configuration management

3. **Application Layer**
   - Secure coding practices
   - Input validation
   - Authentication/authorization

4. **Data Layer**
   - Encryption at rest
   - Encryption in transit
   - Access controls

## Troubleshooting

### No Vulnerabilities Found

If scan finds no vulnerabilities:

1. **Check scan scope**
   - Verify port range includes services
   - Check if services are running
   - Verify network connectivity

2. **Review false negatives**
   - Some checks require admin privileges
   - Some services may not be detected
   - Manual verification recommended

### Too Many False Positives

If scan reports false positives:

1. **Review findings carefully**
   - Verify actual configuration
   - Check evidence in report
   - Consider environment context

2. **Adjust knowledge base**
   - Update rules if needed
   - Document exceptions
   - Contribute improvements

### Performance Issues

If scans are slow:

1. **Reduce scan scope**
   - Limit port range
   - Skip unnecessary scans
   - Scan in stages

2. **Optimize system**
   - Close unused applications
   - Check network bandwidth
   - Verify system resources

## API Usage

### Programmatic Access

Access the API directly:

```python
import requests

API_URL = "http://localhost:8000/api/v1"

# Get dashboard overview
response = requests.get(f"{API_URL}/dashboard/overview")
overview = response.json()
print(f"Total vulnerabilities: {overview['vulnerabilities']['total']}")

# List agents
response = requests.get(f"{API_URL}/agents")
agents = response.json()
for agent in agents:
    print(f"Agent: {agent['hostname']} - {agent['status']}")

# Query vulnerabilities
response = requests.get(
    f"{API_URL}/vulnerabilities",
    params={"risk_level": "critical", "limit": 10}
)
vulns = response.json()
for vuln in vulns:
    print(f"Critical: {vuln['title']}")
```

## Next Steps

- Review [SETUP_GUIDE.md](SETUP_GUIDE.md) for setup instructions
- Check [ARCHITECTURE.md](ARCHITECTURE.md) for technical details
- See [API_DOCUMENTATION.md](API_DOCUMENTATION.md) for API reference
