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
   Admin Server: http://192.168.1.100:8000

To modify settings, edit: ~/.netcrypt-agent/agent_config.json

SUPPORT:

For issues, check the main NetCrypt documentation.

SECURITY NOTICE:

Only use this on networks you own or have authorization to scan.
Unauthorized scanning is illegal.
