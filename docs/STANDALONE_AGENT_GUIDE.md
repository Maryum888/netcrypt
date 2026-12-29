# Standalone Agent - Zero Install Deployment

The standalone agent requires **ONLY Python 3.6+** - no dependencies, no installation!

## Quick Start (3 Steps)

### 1. Configure the Agent

Edit `agent/standalone_agent.py` and change these two lines:

```python
ADMIN_URL = "http://YOUR_SERVER_IP:8000"  # Change to your admin server IP
API_KEY = "agent-api-key-change-this-in-production"  # Match your backend
```

### 2. Copy to Target Machines

**Option A: Direct Copy**
```bash
# Just copy the single Python file
scp agent/standalone_agent.py user@target-ip:~/
```

**Option B: USB Drive**
- Copy `standalone_agent.py` to USB
- Plug into target machine
- Copy to any folder

**Option C: Download**
```bash
# On target machine
curl -O http://your-server/standalone_agent.py
# Or
wget http://your-server/standalone_agent.py
```

### 3. Run on Target Machine

```bash
python3 standalone_agent.py
```

That's it! No installation, no dependencies!

## What It Scans

✅ **SSL/TLS Certificates**
- Expired certificates
- Expiring soon (< 30 days)
- Weak TLS protocols (SSLv2, SSLv3, TLS 1.0/1.1)

✅ **Network Services**
- Open insecure ports (FTP, Telnet, HTTP, etc.)
- Exposed databases (MySQL, PostgreSQL)
- Remote access services (RDP, SMB)

✅ **Host Security**
- End-of-life operating systems
- Firewall status
- System configuration

## Results

**Local Report:**
- Creates folder: `netcrypt_reports/`
- Saves JSON report with all findings

**Dashboard:**
- Automatically registers agent
- Submits results to admin server
- View at: `http://YOUR_SERVER_IP:3000`

## Platform Support

### ✅ macOS
```bash
python3 standalone_agent.py
```

### ✅ Linux (Ubuntu, Debian, CentOS, etc.)
```bash
python3 standalone_agent.py
```

### ✅ Windows
```powershell
python standalone_agent.py
```

### ✅ Any Unix-like OS with Python 3.6+

## Requirements

**ONLY:**
- Python 3.6 or higher (usually pre-installed)

**NO NEED FOR:**
- ❌ Virtual environments
- ❌ pip install
- ❌ nmap
- ❌ External libraries
- ❌ Root/admin privileges (for basic scan)

## Example Usage

### Single Machine
```bash
# 1. Get your admin server IP
ifconfig | grep "inet " | grep -v 127.0.0.1
# Example: 192.168.1.100

# 2. Edit standalone_agent.py (change ADMIN_URL)

# 3. Copy to target
scp standalone_agent.py user@192.168.1.50:~/

# 4. SSH and run
ssh user@192.168.1.50
python3 standalone_agent.py
```

### Multiple Machines (Automated)
```bash
# Edit the script once with your server IP
nano standalone_agent.py

# Deploy and run on multiple machines
for host in 192.168.1.10 192.168.1.11 192.168.1.12; do
    echo "Scanning $host..."
    scp standalone_agent.py user@$host:~/
    ssh user@$host "python3 standalone_agent.py"
done
```

### Schedule with Cron
```bash
# Add to crontab for daily scans at 2 AM
crontab -e

# Add this line:
0 2 * * * python3 ~/standalone_agent.py >> ~/netcrypt_scan.log 2>&1
```

## Output Example

```
╔══════════════════════════════════════════════════════════╗
║          NetCrypt Standalone Agent v1.0                  ║
║     Lightweight Vulnerability Scanner - No Install       ║
╚══════════════════════════════════════════════════════════╝

============================================================
NetCrypt Standalone Agent
Agent ID: 550e8400-e29b-41d4-a716-446655440000
Hostname: MacBook-Pro
IP: 192.168.1.105
============================================================

[1/4] Scanning SSL/TLS certificates...
  Checking SSL on 192.168.1.105:443...
  Checking SSL on 192.168.1.105:8443...
[2/4] Scanning network ports...
  Scanning ports on 192.168.1.105...
[3/4] Checking OS version...
  Checking OS version...
[4/4] Checking system configuration...
  Checking firewall status...

============================================================
Scan Complete!
============================================================
Total Vulnerabilities: 3
  Critical: 0
  High:     1
  Medium:   2
  Low:      0
  Info:     0
============================================================

✓ Report saved: netcrypt_reports/scan_xxx_20231215_120000.json

Submitting results to http://192.168.1.100:8000...
✓ Agent registered
✓ Results submitted successfully

View results at: http://192.168.1.100:3000

Done! Check netcrypt_reports/ for detailed results.
```

## Advantages

✅ **Single File** - Just one Python script
✅ **No Dependencies** - Uses only Python standard library
✅ **No Installation** - Copy and run
✅ **Cross-Platform** - Works on macOS, Linux, Windows
✅ **Lightweight** - Only ~500 lines of code
✅ **Safe** - Read-only scanning, no system changes
✅ **Offline Capable** - Saves results locally even without network

## Limitations

Compared to full agent:
- ⚠️ Fewer vulnerability checks (still covers main risks)
- ⚠️ No advanced crypto analysis (but checks basics)
- ⚠️ No PDF report generation (JSON only)
- ⚠️ Less detailed evidence collection

**Still detects most critical issues:**
- Expired certificates ✅
- Weak TLS ✅
- Insecure services (FTP, Telnet, HTTP) ✅
- Exposed databases ✅
- EOL operating systems ✅
- Disabled firewalls ✅

## Troubleshooting

### Can't connect to admin server
1. Check server is running:
   ```bash
   curl http://YOUR_SERVER_IP:8000/health
   ```

2. Check firewall allows port 8000

3. Verify ADMIN_URL in script is correct

### Permission denied errors
- Most scans work without privileges
- Some checks (like firewall status) need sudo:
  ```bash
  sudo python3 standalone_agent.py
  ```

### Python not found
```bash
# Check Python version
python3 --version

# Install if needed:
# Ubuntu/Debian: sudo apt-get install python3
# CentOS: sudo yum install python3
# macOS: Already installed
```

## Comparison: Standalone vs Full Agent

| Feature | Standalone | Full Agent |
|---------|-----------|------------|
| Installation | None | pip install |
| File Size | 1 file (~20KB) | Many files (~5MB) |
| Dependencies | None | 15+ libraries |
| Deployment | Copy & run | Extract & install |
| Crypto Scans | Basic | Advanced |
| Network Scans | Essential | Comprehensive |
| Host Scans | Basic | Detailed |
| Reports | JSON | JSON + PDF |
| Best For | Quick scans, many machines | Detailed audits |

## When to Use Standalone

✅ **Use Standalone Agent When:**
- Deploying to many machines quickly
- Can't install packages
- Need quick security check
- Restricted environments
- Testing/demo purposes

❌ **Use Full Agent When:**
- Need detailed analysis
- Want PDF reports
- Deploying to few machines long-term
- Need comprehensive coverage
- Compliance requirements

## Security Note

⚠️ **IMPORTANT**: Only scan networks you own or have authorization to scan.

The standalone agent:
- Performs read-only checks
- Makes no system changes
- Requires minimal privileges
- Logs all activity
- Can run in offline mode

## Support

For issues:
1. Check Python version: `python3 --version` (need 3.6+)
2. Verify ADMIN_URL and API_KEY in script
3. Check local report: `netcrypt_reports/*.json`
4. View main documentation: `docs/SETUP_GUIDE.md`
