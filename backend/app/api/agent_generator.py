"""
API endpoints for generating downloadable agent scripts
"""

from fastapi import APIRouter, Depends, HTTPException, Header
from fastapi.responses import Response
from typing import Optional
import os

router = APIRouter()


def verify_api_key(x_api_key: str = Header(...)):
    """Verify API key"""
    # In production, verify against secure storage
    expected_key = os.getenv('AGENT_API_KEY', 'agent-api-key-change-this-in-production')
    if x_api_key != expected_key:
        raise HTTPException(status_code=401, detail="Invalid API key")
    return x_api_key


def get_local_ip():
    """Get the local IP address of the server"""
    import socket
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return "localhost"


@router.get("/generate-script")
async def generate_agent_script(
    admin_url: Optional[str] = None,
    api_key: Optional[str] = None
):
    """
    Generate standalone agent script with pre-configured admin URL

    Returns a Python script that can be deployed to any host
    """

    # Read the template script
    script_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(__file__)))),
        'agent',
        'deep_standalone_agent.py'
    )

    try:
        with open(script_path, 'r') as f:
            script_content = f.read()
    except FileNotFoundError:
        raise HTTPException(status_code=500, detail="Agent script template not found")

    # Get default values if not provided
    if not admin_url:
        # Auto-detect server's local IP
        server_ip = get_local_ip()
        admin_url = f"http://{server_ip}:8000"

    if not api_key:
        api_key = os.getenv('AGENT_API_KEY', 'agent-api-key-change-this-in-production')

    # Replace configuration placeholders
    script_content = script_content.replace(
        'ADMIN_URL = "http://192.168.1.8:8000"',
        f'ADMIN_URL = "{admin_url}"'
    )
    script_content = script_content.replace(
        'API_KEY = "agent-api-key-change-this-in-production"',
        f'API_KEY = "{api_key}"'
    )

    # Return as downloadable Python file
    return Response(
        content=script_content,
        media_type="text/x-python",
        headers={
            "Content-Disposition": "attachment; filename=netcrypt_agent.py"
        }
    )


@router.get("/download-script")
async def download_agent_script(
    server_ip: str,
    x_api_key: str = Header(...)
):
    """
    Download standalone agent script configured for specific server

    Args:
        server_ip: IP address or hostname of admin server (e.g., 192.168.1.100)
    """

    # Verify API key
    verify_api_key(x_api_key)

    # Construct admin URL
    admin_url = f"http://{server_ip}:8000"

    # Read the template script
    script_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(__file__)))),
        'agent',
        'deep_standalone_agent.py'
    )

    try:
        with open(script_path, 'r') as f:
            script_content = f.read()
    except FileNotFoundError:
        raise HTTPException(status_code=500, detail="Agent script template not found")

    # Replace configuration
    script_content = script_content.replace(
        'ADMIN_URL = "http://192.168.1.8:8000"',
        f'ADMIN_URL = "{admin_url}"'
    )

    api_key = os.getenv('AGENT_API_KEY', 'agent-api-key-change-this-in-production')
    script_content = script_content.replace(
        'API_KEY = "agent-api-key-change-this-in-production"',
        f'API_KEY = "{api_key}"'
    )

    # Return as downloadable file
    return Response(
        content=script_content,
        media_type="text/x-python",
        headers={
            "Content-Disposition": f"attachment; filename=netcrypt_agent_{server_ip.replace('.', '_')}.py"
        }
    )


@router.get("/server-ip")
async def get_server_ip():
    """Get the server's local IP address"""
    return {
        "server_ip": get_local_ip(),
        "admin_url": f"http://{get_local_ip()}:8000",
        "dashboard_url": f"http://{get_local_ip()}:3000"
    }


@router.get("/script-info")
async def get_script_info():
    """Get information about the standalone agent script"""

    return {
        "name": "NetCrypt Deep Standalone Agent",
        "version": "2.0",
        "requirements": "Python 3.6+ only (no pip packages)",
        "features": [
            "SSL/TLS certificate scanning",
            "Comprehensive port scanning (no nmap required)",
            "Operating system EOL detection",
            "Firewall status check",
            "WiFi security check",
            "System misconfiguration detection",
            "Outdated software detection",
            "Automatic report generation",
            "Admin dashboard submission"
        ],
        "file_size_kb": 35,
        "scan_duration_avg": "30-60 seconds",
        "platforms": ["Windows", "Linux", "macOS"],
        "deployment": {
            "steps": [
                "Download script from admin dashboard",
                "Copy to target host",
                "Run: python3 netcrypt_agent.py",
                "View results in admin dashboard"
            ],
            "no_installation": True,
            "zero_dependencies": True
        }
    }
