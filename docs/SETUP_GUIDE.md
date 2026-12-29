# NetCrypt Setup Guide

Complete setup guide for the NetCrypt Network Vulnerability Scanner.

## Prerequisites

### System Requirements
- Python 3.9 or higher
- Node.js 18 or higher
- MySQL 8.0 or higher
- Git

### Required Tools
- `nmap` - Network scanning
- `ssh-keyscan` - SSH configuration scanning
- Administrative/sudo privileges (for some scans)

## Installation Steps

### 1. Clone the Repository

```bash
cd /path/to/your/projects
# Repository already at: /Users/apple/Code/mannan_network_vuln_scanner
cd mannan_network_vuln_scanner
```

### 2. Setup MySQL Database

```bash
# Login to MySQL
mysql -u root -p

# Create database
CREATE DATABASE netcrypt;

# Create user (optional, for production)
CREATE USER 'netcrypt_user'@'localhost' IDENTIFIED BY 'your_secure_password';
GRANT ALL PRIVILEGES ON netcrypt.* TO 'netcrypt_user'@'localhost';
FLUSH PRIVILEGES;
EXIT;
```

### 3. Setup Backend (Admin Server)

```bash
cd backend

# Create virtual environment
python3 -m venv venv

# Activate virtual environment
source venv/bin/activate  # On macOS/Linux
# OR
venv\Scripts\activate  # On Windows

# Install dependencies
pip install -r requirements.txt

# Create .env file
cp .env.example .env

# Edit .env with your settings
nano .env  # or use your preferred editor
```

Update `.env` file:
```env
DATABASE_URL=mysql+pymysql://root:your_password@localhost:3306/netcrypt
SECRET_KEY=your-super-secret-key-generate-with-openssl-rand-hex-32
AGENT_API_KEY=your-agent-api-key-keep-this-secure
```

### 4. Setup Frontend (Dashboard)

```bash
cd ../frontend

# Install dependencies
npm install

# Create environment file (optional)
echo "VITE_API_URL=http://localhost:8000/api/v1" > .env
```

### 5. Setup Agent

```bash
cd ../agent

# Create virtual environment
python3 -m venv venv

# Activate virtual environment
source venv/bin/activate  # On macOS/Linux
# OR
venv\Scripts\activate  # On Windows

# Install dependencies
pip install -r requirements.txt

# Install system dependencies
# On macOS:
brew install nmap

# On Ubuntu/Debian:
sudo apt-get install nmap

# On Windows:
# Download and install nmap from https://nmap.org/download.html
```

## Running the Application

### Option 1: Run All Components Separately

#### Terminal 1: Start Backend
```bash
cd backend
source venv/bin/activate
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Backend will be available at: `http://localhost:8000`
API documentation: `http://localhost:8000/docs`

#### Terminal 2: Start Frontend
```bash
cd frontend
npm run dev
```

Frontend will be available at: `http://localhost:3000`

#### Terminal 3: Run Agent
```bash
cd agent
source venv/bin/activate
python agent_main.py
```

### Option 2: Using Shell Scripts (Create Helper Scripts)

Create `start-backend.sh`:
```bash
#!/bin/bash
cd backend
source venv/bin/activate
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Create `start-frontend.sh`:
```bash
#!/bin/bash
cd frontend
npm run dev
```

Create `start-agent.sh`:
```bash
#!/bin/bash
cd agent
source venv/bin/activate
python agent_main.py
```

Make them executable:
```bash
chmod +x start-*.sh
```

## First Time Setup

### 1. Start Backend and Frontend

Start the backend and frontend as described above.

### 2. Verify Backend is Running

Open browser and navigate to:
- Health check: `http://localhost:8000/health`
- API docs: `http://localhost:8000/docs`

### 3. Verify Frontend is Running

Open browser and navigate to: `http://localhost:3000`

You should see the NetCrypt dashboard (empty initially).

### 4. Run Your First Scan

```bash
cd agent
source venv/bin/activate

# Run a scan (this will automatically register the agent)
python agent_main.py \
  --admin-url http://localhost:8000 \
  --api-key agent-api-key-change-this-in-production

# Or run without submitting to admin (local only)
python agent_main.py --no-submit
```

### 5. View Results

1. Refresh the dashboard at `http://localhost:3000`
2. Check local reports in `agent/reports/`
3. Check local database: `agent/agent_data.db`

## Configuration Options

### Backend Configuration (.env)

```env
# API Settings
API_V1_STR=/api/v1
PROJECT_NAME=NetCrypt Admin API

# Database
DATABASE_URL=mysql+pymysql://user:pass@localhost:3306/netcrypt

# Security
SECRET_KEY=your-secret-key
AGENT_API_KEY=your-agent-api-key

# CORS (for frontend)
BACKEND_CORS_ORIGINS=http://localhost:3000,http://localhost:5173
```

### Agent Configuration (Command Line)

```bash
# Full scan with all options
python agent_main.py \
  --admin-url http://localhost:8000 \
  --api-key your-api-key \
  --port-range 1-65535

# Only crypto scan
python agent_main.py --crypto-only

# Only network scan
python agent_main.py --network-only

# Only host scan
python agent_main.py --host-only

# Don't submit to admin (local only)
python agent_main.py --no-submit

# Custom port range
python agent_main.py --port-range 1-1000
```

## Troubleshooting

### Backend Issues

**Issue: Database connection error**
```
Solution:
1. Verify MySQL is running: sudo systemctl status mysql
2. Check DATABASE_URL in .env
3. Verify database exists: mysql -u root -p -e "SHOW DATABASES;"
```

**Issue: Module import errors**
```
Solution:
1. Ensure virtual environment is activated
2. Reinstall dependencies: pip install -r requirements.txt
3. Check Python version: python --version (should be 3.9+)
```

### Frontend Issues

**Issue: Cannot connect to API**
```
Solution:
1. Verify backend is running on port 8000
2. Check browser console for CORS errors
3. Verify BACKEND_CORS_ORIGINS in backend .env includes your frontend URL
```

**Issue: npm install fails**
```
Solution:
1. Update npm: npm install -g npm@latest
2. Clear cache: npm cache clean --force
3. Delete node_modules and package-lock.json, then reinstall
```

### Agent Issues

**Issue: Permission denied errors**
```
Solution:
1. Some scans require sudo/admin privileges
2. Run with sudo: sudo python agent_main.py (use carefully)
3. Or skip privileged checks
```

**Issue: nmap not found**
```
Solution:
1. Install nmap:
   - macOS: brew install nmap
   - Linux: sudo apt-get install nmap
   - Windows: download from nmap.org
2. Verify installation: nmap --version
```

**Issue: Cannot connect to admin server**
```
Solution:
1. Verify admin server is running
2. Check --admin-url parameter
3. Verify API key matches backend configuration
4. Check firewall settings
```

## Security Considerations

### For Educational/Lab Use

1. **Change Default Credentials**
   - Update SECRET_KEY in backend .env
   - Update AGENT_API_KEY in backend .env
   - Use strong, random keys

2. **Network Isolation**
   - Run in isolated lab network
   - Do not expose to internet
   - Use firewall rules

3. **Access Control**
   - Limit dashboard access to authorized users
   - Consider adding authentication to frontend
   - Use VPN for remote access

### For Production Use

**⚠️ WARNING: This is an educational project. For production use:**

1. Add proper authentication to frontend
2. Implement SSL/TLS (HTTPS)
3. Use strong database credentials
4. Implement role-based access control
5. Add audit logging
6. Regular security updates
7. Professional security review

## Next Steps

1. Review the [USAGE_GUIDE.md](USAGE_GUIDE.md) for detailed usage instructions
2. Check [ARCHITECTURE.md](ARCHITECTURE.md) for system architecture
3. Review [API_DOCUMENTATION.md](API_DOCUMENTATION.md) for API details
4. See examples in [EXAMPLES.md](EXAMPLES.md)

## Support

For issues or questions:
1. Check this documentation
2. Review error logs in terminal output
3. Check browser console (F12) for frontend issues
4. Review generated reports in `agent/reports/`
