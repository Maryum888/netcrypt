# NetCrypt Agent Deployment Guide

Quick guide for deploying agents to network devices.

## Quick Start

### Step 1: Create Agent Package

From your admin server machine:

```bash
cd /Users/apple/Code/mannan_network_vuln_scanner

# Get your admin server IP
ifconfig | grep "inet " | grep -v 127.0.0.1

# Create package (replace with your admin IP)
chmod +x create_agent_package.sh
./create_agent_package.sh http://YOUR_ADMIN_IP:8000 agent-api-key-change-this-in-production
```

This creates a file like: `netcrypt-agent-20231215-120000.tar.gz`

### Step 2: Deploy to Target Machines

#### Option A: Manual Transfer (Recommended for beginners)

```bash
# 1. Transfer package to target machine
scp netcrypt-agent-*.tar.gz user@target-ip:~/

# 2. SSH into target machine
ssh user@target-ip

# 3. Extract and install
tar -xzf netcrypt-agent-*.tar.gz
chmod +x install_agent.sh
./install_agent.sh .

# 4. Run the agent
cd ~/.netcrypt-agent
source venv/bin/activate
python agent_main.py
```

#### Option B: USB Drive

1. Copy `netcrypt-agent-*.tar.gz` to USB drive
2. On target machine, copy from USB to home directory
3. Follow extraction and installation steps above

#### Option C: Automated (Advanced)

```bash
# Deploy to multiple machines
for host in 192.168.1.10 192.168.1.11 192.168.1.12; do
    echo "Deploying to $host..."
    scp netcrypt-agent-*.tar.gz user@$host:~/
    ssh user@$host "tar -xzf netcrypt-agent-*.tar.gz && chmod +x install_agent.sh && ./install_agent.sh ."
done
```

## What Gets Installed

The agent installs to: `~/.netcrypt-agent/`

Contents:
```
~/.netcrypt-agent/
├── agent_main.py           # Main agent script
├── scanners/               # Vulnerability scanners
├── analyzer/               # Analysis engine
├── db/                     # Local database
├── reports/                # Generated reports
├── shared/                 # Shared modules
├── venv/                   # Python virtual environment
├── agent_config.json       # Configuration
└── requirements.txt        # Dependencies
```

## Running the Agent

### One-Time Scan

```bash
cd ~/.netcrypt-agent
source venv/bin/activate
python agent_main.py
```

### Scheduled Scans (Cron)

Add to crontab for daily scans at 2 AM:

```bash
crontab -e

# Add this line:
0 2 * * * cd ~/.netcrypt-agent && source venv/bin/activate && python agent_main.py >> logs/agent.log 2>&1
```

### Run as Service (systemd - Linux)

Create service file: `/etc/systemd/system/netcrypt-agent.service`

```ini
[Unit]
Description=NetCrypt Vulnerability Scanner Agent
After=network.target

[Service]
Type=simple
User=YOUR_USERNAME
WorkingDirectory=/home/YOUR_USERNAME/.netcrypt-agent
ExecStart=/home/YOUR_USERNAME/.netcrypt-agent/venv/bin/python agent_main.py
Restart=on-failure
RestartSec=300

[Install]
WantedBy=multi-user.target
```

Enable and start:
```bash
sudo systemctl enable netcrypt-agent
sudo systemctl start netcrypt-agent
sudo systemctl status netcrypt-agent
```

## Configuration

Edit `~/.netcrypt-agent/agent_config.json`:

```json
{
  "admin_url": "http://192.168.1.100:8000",
  "api_key": "your-api-key",
  "auto_scan_on_startup": false,
  "scan_interval_hours": 24,
  "scan_config": {
    "scan_crypto": true,
    "scan_network": true,
    "scan_host": true,
    "port_range": "1-1000",
    "submit_to_admin": true
  }
}
```

## Verifying Installation

1. **Check agent registered:**
   - Open dashboard: `http://YOUR_ADMIN_IP:3000/agents`
   - Look for the new agent

2. **Check scan results:**
   - Local reports: `~/.netcrypt-agent/reports/`
   - Dashboard: `http://YOUR_ADMIN_IP:3000/scans`

3. **Check logs:**
   ```bash
   tail -f ~/.netcrypt-agent/logs/agent.log
   ```

## Platform-Specific Notes

### macOS

Install nmap first:
```bash
brew install nmap
```

### Ubuntu/Debian

Install dependencies:
```bash
sudo apt-get update
sudo apt-get install -y python3 python3-pip python3-venv nmap
```

### CentOS/RHEL

Install dependencies:
```bash
sudo yum install -y python3 python3-pip nmap
```

### Windows

1. Install Python 3.9+ from python.org
2. Install nmap from nmap.org
3. Extract package to: `C:\netcrypt-agent\`
4. Run PowerShell as Administrator:
   ```powershell
   cd C:\netcrypt-agent
   python -m venv venv
   .\venv\Scripts\activate
   pip install -r requirements.txt
   python agent_main.py
   ```

## Troubleshooting

### Agent won't connect to admin

1. Check admin server is running:
   ```bash
   curl http://YOUR_ADMIN_IP:8000/health
   ```

2. Check firewall allows port 8000:
   ```bash
   # On admin server (Linux)
   sudo ufw allow 8000

   # On admin server (macOS)
   # System Preferences > Security & Privacy > Firewall > Firewall Options
   ```

3. Verify API key matches backend configuration

### Permission denied errors

Some scans need elevated privileges:
```bash
sudo ~/.netcrypt-agent/venv/bin/python ~/.netcrypt-agent/agent_main.py
```

### nmap not found

Install nmap for your platform (see Platform-Specific Notes above)

## Uninstalling

```bash
# Stop service (if running)
sudo systemctl stop netcrypt-agent
sudo systemctl disable netcrypt-agent

# Remove cron job
crontab -e
# Delete the netcrypt line

# Remove files
rm -rf ~/.netcrypt-agent
```

## Network Requirements

### Outbound (from agent to admin)
- Port 8000 (HTTP) to admin server IP

### Inbound (to agent)
- None required

## Security Best Practices

1. **Change default API key** in agent_config.json
2. **Use HTTPS** for admin server in production
3. **Restrict admin server access** with firewall rules
4. **Run agent as non-root** user when possible
5. **Review scan results** before sharing
6. **Keep software updated** (Python, nmap, dependencies)

## Multi-Device Deployment Checklist

- [ ] Admin server running and accessible
- [ ] Created agent package with correct admin URL
- [ ] Tested package on one machine first
- [ ] Documented which machines have agents
- [ ] Set up scheduled scans or service
- [ ] Verified agents appear in dashboard
- [ ] Tested scan results submission

## Support

For issues, check:
1. Agent logs: `~/.netcrypt-agent/logs/`
2. Backend logs (on admin server)
3. Dashboard for agent status
4. Main documentation: `docs/SETUP_GUIDE.md`
