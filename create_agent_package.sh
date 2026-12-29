#!/bin/bash
# Create NetCrypt Agent Deployment Package

set -e

# Configuration
ADMIN_URL="${1:-http://localhost:8000}"
API_KEY="${2:-agent-api-key-change-this-in-production}"
OUTPUT_DIR="agent_package"

echo "================================="
echo "NetCrypt Agent Package Creator"
echo "================================="
echo ""
echo "Admin URL: $ADMIN_URL"
echo "API Key: $API_KEY"
echo ""

# Clean previous package
rm -rf "$OUTPUT_DIR"
mkdir -p "$OUTPUT_DIR"

# Copy agent source files
echo "Copying agent files..."
cp -r agent/scanners "$OUTPUT_DIR/"
cp -r agent/analyzer "$OUTPUT_DIR/"
cp -r agent/db "$OUTPUT_DIR/"
cp -r agent/reports "$OUTPUT_DIR/"
cp -r agent/utils "$OUTPUT_DIR/"
cp agent/agent_main.py "$OUTPUT_DIR/"
cp agent/requirements.txt "$OUTPUT_DIR/"
cp agent/install_agent.sh "$OUTPUT_DIR/"

# Copy shared modules
mkdir -p "$OUTPUT_DIR/shared"
cp -r shared/schemas "$OUTPUT_DIR/shared/"
cp -r shared/knowledge_base "$OUTPUT_DIR/shared/"

# Create configuration file with provided values
cat > "$OUTPUT_DIR/agent_config.json" <<EOF
{
  "admin_url": "$ADMIN_URL",
  "api_key": "$API_KEY",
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
EOF

# Create README
cat > "$OUTPUT_DIR/README.txt" <<EOF
NetCrypt Agent Installation Package
====================================

This package contains the NetCrypt vulnerability scanning agent.

PREREQUISITES:
- Python 3.9 or higher
- nmap (optional but recommended)

INSTALLATION:

1. Extract this package to your target machine
2. Run the installation script:

   chmod +x install_agent.sh
   ./install_agent.sh .

3. The agent will be installed in: ~/.netcrypt-agent

RUNNING THE AGENT:

   cd ~/.netcrypt-agent
   source venv/bin/activate
   python agent_main.py

CONFIGURATION:

The agent is pre-configured to connect to:
   Admin Server: $ADMIN_URL

To modify settings, edit: ~/.netcrypt-agent/agent_config.json

SUPPORT:

For issues, check the main NetCrypt documentation.

SECURITY NOTICE:

Only use this on networks you own or have authorization to scan.
Unauthorized scanning is illegal.
EOF

# Make install script executable
chmod +x "$OUTPUT_DIR/install_agent.sh"

# Create archive
PACKAGE_NAME="netcrypt-agent-$(date +%Y%m%d-%H%M%S).tar.gz"
tar -czf "$PACKAGE_NAME" -C "$OUTPUT_DIR" .

echo ""
echo "================================="
echo "Package Created Successfully!"
echo "================================="
echo ""
echo "Package: $PACKAGE_NAME"
echo "Size: $(du -h "$PACKAGE_NAME" | cut -f1)"
echo ""
echo "DEPLOYMENT INSTRUCTIONS:"
echo ""
echo "1. Transfer package to target machine:"
echo "   scp $PACKAGE_NAME user@target-ip:~/"
echo ""
echo "2. On target machine:"
echo "   tar -xzf $PACKAGE_NAME"
echo "   chmod +x install_agent.sh"
echo "   ./install_agent.sh ."
echo ""
echo "3. Run the agent:"
echo "   cd ~/.netcrypt-agent"
echo "   source venv/bin/activate"
echo "   python agent_main.py"
echo ""
