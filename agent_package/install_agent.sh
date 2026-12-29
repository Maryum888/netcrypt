#!/bin/bash
# NetCrypt Agent Installation Script

set -e

echo "================================="
echo "NetCrypt Agent Installer"
echo "================================="
echo ""

# Check Python version
if ! command -v python3 &> /dev/null; then
    echo "Error: Python 3 is not installed"
    exit 1
fi

PYTHON_VERSION=$(python3 -c 'import sys; print(".".join(map(str, sys.version_info[:2])))')
echo "✓ Python $PYTHON_VERSION found"

# Check for nmap
if ! command -v nmap &> /dev/null; then
    echo "Warning: nmap is not installed. Some scans will be skipped."
    echo "Install nmap:"
    echo "  macOS:   brew install nmap"
    echo "  Ubuntu:  sudo apt-get install nmap"
    echo "  CentOS:  sudo yum install nmap"
    echo ""
fi

# Create installation directory
INSTALL_DIR="${HOME}/.netcrypt-agent"
echo "Installing to: $INSTALL_DIR"

mkdir -p "$INSTALL_DIR"
cd "$INSTALL_DIR"

# Copy agent files
echo "Copying agent files..."
cp -r "$1"/* .

# Create virtual environment
echo "Creating virtual environment..."
python3 -m venv venv

# Activate virtual environment
source venv/bin/activate

# Install dependencies
echo "Installing dependencies..."
pip install --upgrade pip > /dev/null 2>&1
pip install -r requirements.txt

# Create directories
mkdir -p reports
mkdir -p logs

# Load configuration
if [ -f "agent_config.json" ]; then
    echo "✓ Configuration file found"
else
    echo "Warning: No configuration file found"
fi

echo ""
echo "================================="
echo "Installation Complete!"
echo "================================="
echo ""
echo "Agent installed in: $INSTALL_DIR"
echo ""
echo "To run the agent:"
echo "  cd $INSTALL_DIR"
echo "  source venv/bin/activate"
echo "  python agent_main.py"
echo ""
echo "To run as a service, see the documentation."
echo ""
