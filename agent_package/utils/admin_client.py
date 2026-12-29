"""
Client for communicating with admin server
"""

import requests
import json
from typing import Dict, Any, Optional
from datetime import datetime


class AdminClient:
    """Client for agent-to-admin communication"""

    def __init__(self, admin_url: str, api_key: str):
        """
        Initialize admin client

        Args:
            admin_url: Base URL of admin server
            api_key: API key for authentication
        """
        self.admin_url = admin_url.rstrip('/')
        self.api_key = api_key
        self.headers = {
            'X-API-Key': api_key,
            'Content-Type': 'application/json'
        }

    def register_agent(self, agent_data: Dict[str, Any]) -> bool:
        """
        Register agent with admin server

        Args:
            agent_data: Agent information

        Returns:
            True if successful
        """
        try:
            response = requests.post(
                f"{self.admin_url}/api/v1/agents/register",
                headers=self.headers,
                json=agent_data,
                timeout=30
            )

            if response.status_code in [200, 201]:
                return True
            else:
                print(f"Agent registration failed: {response.status_code} - {response.text}")
                return False

        except Exception as e:
            print(f"Error registering agent: {e}")
            return False

    def submit_scan_result(self, scan_data: Dict[str, Any]) -> bool:
        """
        Submit scan results to admin server

        Args:
            scan_data: Complete scan result

        Returns:
            True if successful
        """
        try:
            # Serialize datetime objects
            def serialize_datetime(obj):
                if isinstance(obj, datetime):
                    return obj.isoformat()
                return obj

            # Convert datetime objects in scan_data
            scan_json = json.loads(json.dumps(scan_data, default=serialize_datetime))

            response = requests.post(
                f"{self.admin_url}/api/v1/scans/submit",
                headers=self.headers,
                json=scan_json,
                timeout=60
            )

            if response.status_code in [200, 201]:
                print(f"Scan result submitted successfully: {scan_data['scan_id']}")
                return True
            else:
                print(f"Scan submission failed: {response.status_code} - {response.text}")
                return False

        except Exception as e:
            print(f"Error submitting scan result: {e}")
            return False

    def send_heartbeat(self, agent_id: str) -> bool:
        """
        Send heartbeat to admin server

        Args:
            agent_id: Agent ID

        Returns:
            True if successful
        """
        try:
            response = requests.post(
                f"{self.admin_url}/api/v1/agents/{agent_id}/heartbeat",
                headers=self.headers,
                timeout=10
            )

            return response.status_code == 200

        except Exception as e:
            print(f"Error sending heartbeat: {e}")
            return False

    def test_connection(self) -> bool:
        """
        Test connection to admin server

        Returns:
            True if server is reachable
        """
        try:
            response = requests.get(
                f"{self.admin_url}/health",
                timeout=10
            )

            return response.status_code == 200

        except Exception as e:
            print(f"Connection test failed: {e}")
            return False
