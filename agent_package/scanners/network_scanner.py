"""
Network vulnerability scanner
Scans for open ports, unencrypted services, and network misconfigurations
"""

import socket
import nmap
from typing import List, Dict, Any
import netifaces
import subprocess
import platform
import re


class NetworkScanner:
    """Scanner for network vulnerabilities"""

    def __init__(self):
        self.nm = nmap.PortScanner()
        self.results = []

    def get_local_network_info(self) -> Dict[str, Any]:
        """
        Get local network interface information

        Returns:
            Dictionary with network info
        """
        info = {
            "interfaces": [],
            "default_gateway": None
        }

        # Get all interfaces
        for interface in netifaces.interfaces():
            addrs = netifaces.ifaddresses(interface)

            if netifaces.AF_INET in addrs:
                for addr_info in addrs[netifaces.AF_INET]:
                    info["interfaces"].append({
                        "interface": interface,
                        "ip": addr_info.get("addr"),
                        "netmask": addr_info.get("netmask"),
                        "broadcast": addr_info.get("broadcast")
                    })

        # Get default gateway
        gateways = netifaces.gateways()
        if 'default' in gateways and netifaces.AF_INET in gateways['default']:
            info["default_gateway"] = gateways['default'][netifaces.AF_INET][0]

        return info

    def scan_ports(self, host: str, port_range: str = "1-1000") -> List[Dict[str, Any]]:
        """
        Scan for open ports and identify services

        Args:
            host: Target host (usually local IP)
            port_range: Port range to scan (e.g., "1-1000")

        Returns:
            List of vulnerability findings
        """
        findings = []

        try:
            # Perform port scan
            self.nm.scan(host, port_range, arguments='-sV -sC --version-light')

            if host in self.nm.all_hosts():
                for proto in self.nm[host].all_protocols():
                    ports = self.nm[host][proto].keys()

                    for port in ports:
                        port_info = self.nm[host][proto][port]
                        state = port_info['state']

                        if state == 'open':
                            service_name = port_info.get('name', 'unknown')
                            product = port_info.get('product', '')
                            version = port_info.get('version', '')

                            # Check against known insecure services
                            findings.extend(
                                self._check_insecure_service(
                                    host, port, service_name, product, version, proto
                                )
                            )

        except Exception as e:
            findings.append({
                "title": "Port Scan Error",
                "description": f"Error during port scan: {str(e)}",
                "category": "network",
                "type": "open_port",
                "risk_level": "info",
                "affected_resource": host,
                "evidence": {"error": str(e)},
                "remediation": "Manual inspection may be required"
            })

        return findings

    def _check_insecure_service(
        self,
        host: str,
        port: int,
        service: str,
        product: str,
        version: str,
        protocol: str
    ) -> List[Dict[str, Any]]:
        """Check if service is insecure or misconfigured"""
        findings = []

        # Define insecure services
        insecure_services = {
            21: {
                "name": "FTP",
                "risk": "critical",
                "description": "FTP transmits credentials in plaintext",
                "remediation": "Replace with SFTP (port 22) or FTPS (port 990)",
                "cwe": ["CWE-319"]
            },
            23: {
                "name": "Telnet",
                "risk": "critical",
                "description": "Telnet transmits all data including credentials in plaintext",
                "remediation": "Replace with SSH (port 22)",
                "cwe": ["CWE-319"]
            },
            69: {
                "name": "TFTP",
                "risk": "critical",
                "description": "TFTP has no authentication and transmits data in plaintext",
                "remediation": "Disable TFTP or use SFTP",
                "cwe": ["CWE-306", "CWE-319"]
            },
            80: {
                "name": "HTTP",
                "risk": "high",
                "description": "HTTP transmits data without encryption",
                "remediation": "Use HTTPS (port 443) instead",
                "cwe": ["CWE-319"]
            },
            110: {
                "name": "POP3",
                "risk": "high",
                "description": "POP3 transmits email credentials in plaintext",
                "remediation": "Use POP3S (port 995) with TLS",
                "cwe": ["CWE-319"]
            },
            143: {
                "name": "IMAP",
                "risk": "high",
                "description": "IMAP transmits email credentials in plaintext",
                "remediation": "Use IMAPS (port 993) with TLS",
                "cwe": ["CWE-319"]
            },
            445: {
                "name": "SMB",
                "risk": "high",
                "description": "SMB exposed to network, vulnerable to various attacks including EternalBlue",
                "remediation": "Ensure SMBv1 is disabled, apply latest patches, use firewall rules",
                "cve": ["CVE-2017-0144"]
            },
            3306: {
                "name": "MySQL",
                "risk": "high",
                "description": "MySQL database exposed to network",
                "remediation": "Bind MySQL to localhost only or use VPN/firewall",
                "cwe": ["CWE-1188"]
            },
            5432: {
                "name": "PostgreSQL",
                "risk": "high",
                "description": "PostgreSQL database exposed to network",
                "remediation": "Bind PostgreSQL to localhost only or use VPN/firewall",
                "cwe": ["CWE-1188"]
            },
            6379: {
                "name": "Redis",
                "risk": "high",
                "description": "Redis exposed to network without authentication",
                "remediation": "Bind Redis to localhost only and enable authentication",
                "cwe": ["CWE-306"]
            },
            27017: {
                "name": "MongoDB",
                "risk": "high",
                "description": "MongoDB exposed to network",
                "remediation": "Bind MongoDB to localhost only and enable authentication",
                "cwe": ["CWE-306"]
            },
            3389: {
                "name": "RDP",
                "risk": "medium",
                "description": "RDP exposed to network, frequent target for brute-force attacks",
                "remediation": "Use VPN, enable Network Level Authentication, use strong passwords",
                "cve": ["CVE-2019-0708"]
            },
            5900: {
                "name": "VNC",
                "risk": "medium",
                "description": "VNC often has weak authentication",
                "remediation": "Use SSH tunnel or VPN for VNC access",
                "cwe": ["CWE-287"]
            }
        }

        if port in insecure_services:
            service_info = insecure_services[port]

            finding = {
                "title": f"Insecure Service: {service_info['name']} on port {port}",
                "description": service_info['description'],
                "category": "network",
                "type": "unencrypted_service",
                "risk_level": service_info['risk'],
                "affected_resource": f"{host}:{port}",
                "port": port,
                "protocol": protocol.upper(),
                "cwe_ids": service_info.get('cwe', []),
                "cve_ids": service_info.get('cve', []),
                "evidence": {
                    "service": service,
                    "product": product,
                    "version": version
                },
                "remediation": service_info['remediation']
            }
            findings.append(finding)

        # Check for services that shouldn't be publicly accessible
        elif port in [22, 8080, 8443, 9200, 5601]:
            service_warnings = {
                22: ("SSH publicly accessible", "medium", "Limit SSH access to specific IPs or use VPN"),
                8080: ("HTTP proxy/alternate port", "medium", "Ensure authentication is required"),
                8443: ("HTTPS alternate port", "medium", "Ensure not exposing admin panels"),
                9200: ("Elasticsearch", "high", "Bind to localhost only or use authentication"),
                5601: ("Kibana", "high", "Use authentication and reverse proxy")
            }

            if port in service_warnings:
                title, risk, remediation = service_warnings[port]
                findings.append({
                    "title": f"{title}: Port {port}",
                    "description": f"Service on port {port} may be unnecessarily exposed",
                    "category": "network",
                    "type": "open_port",
                    "risk_level": risk,
                    "affected_resource": f"{host}:{port}",
                    "port": port,
                    "protocol": protocol.upper(),
                    "evidence": {
                        "service": service,
                        "product": product,
                        "version": version
                    },
                    "remediation": remediation
                })

        return findings

    def check_firewall_status(self) -> List[Dict[str, Any]]:
        """
        Check if firewall is enabled

        Returns:
            List of vulnerability findings
        """
        findings = []
        os_name = platform.system()

        try:
            if os_name == "Linux":
                # Check iptables or ufw
                try:
                    result = subprocess.run(
                        ['ufw', 'status'],
                        capture_output=True,
                        text=True,
                        timeout=5
                    )
                    if 'inactive' in result.stdout.lower():
                        findings.append({
                            "title": "Firewall Disabled",
                            "description": "UFW firewall is inactive",
                            "category": "host",
                            "type": "misconfiguration",
                            "risk_level": "high",
                            "affected_resource": "localhost",
                            "evidence": {"firewall": "ufw", "status": "inactive"},
                            "remediation": "Enable UFW: sudo ufw enable"
                        })
                except FileNotFoundError:
                    # Try iptables
                    result = subprocess.run(
                        ['iptables', '-L'],
                        capture_output=True,
                        text=True,
                        timeout=5
                    )
                    # If iptables is empty, firewall might be disabled
                    pass

            elif os_name == "Darwin":  # macOS
                result = subprocess.run(
                    ['sudo', 'pfctl', '-s', 'info'],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                if 'Disabled' in result.stdout or 'Status: Disabled' in result.stdout:
                    findings.append({
                        "title": "Firewall Disabled",
                        "description": "macOS packet filter (pf) firewall is disabled",
                        "category": "host",
                        "type": "misconfiguration",
                        "risk_level": "medium",
                        "affected_resource": "localhost",
                        "evidence": {"firewall": "pf", "status": "disabled"},
                        "remediation": "Enable firewall in System Preferences > Security & Privacy"
                    })

            elif os_name == "Windows":
                result = subprocess.run(
                    ['netsh', 'advfirewall', 'show', 'allprofiles', 'state'],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                if 'OFF' in result.stdout:
                    findings.append({
                        "title": "Windows Firewall Disabled",
                        "description": "Windows Defender Firewall is turned off",
                        "category": "host",
                        "type": "misconfiguration",
                        "risk_level": "high",
                        "affected_resource": "localhost",
                        "evidence": {"firewall": "Windows Defender", "status": "OFF"},
                        "remediation": "Enable Windows Defender Firewall in Control Panel"
                    })

        except Exception as e:
            pass  # Firewall check is best-effort

        return findings

    def scan_wifi_security(self) -> List[Dict[str, Any]]:
        """
        Scan WiFi security (if applicable)

        Returns:
            List of vulnerability findings
        """
        findings = []
        os_name = platform.system()

        try:
            if os_name == "Darwin":  # macOS
                # Get current WiFi network info
                result = subprocess.run(
                    ['/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport', '-I'],
                    capture_output=True,
                    text=True,
                    timeout=5
                )

                if result.returncode == 0:
                    output = result.stdout

                    # Extract SSID and security type
                    ssid_match = re.search(r'SSID: (.+)', output)
                    security_match = re.search(r'link auth: (.+)', output)

                    if ssid_match and security_match:
                        ssid = ssid_match.group(1).strip()
                        security = security_match.group(1).strip()

                        # Check for weak WiFi security
                        if 'none' in security.lower() or 'open' in security.lower():
                            findings.append({
                                "title": "Open/Unencrypted WiFi Network",
                                "description": f"Connected to unencrypted WiFi network: {ssid}",
                                "category": "network",
                                "type": "weak_wifi",
                                "risk_level": "critical",
                                "affected_resource": ssid,
                                "protocol": "WiFi",
                                "evidence": {"ssid": ssid, "security": security},
                                "remediation": "Connect to a secure WPA2 or WPA3 network"
                            })
                        elif 'wep' in security.lower():
                            findings.append({
                                "title": "WEP WiFi Encryption Detected",
                                "description": f"Connected to WiFi with weak WEP encryption: {ssid}",
                                "category": "network",
                                "type": "weak_wifi",
                                "risk_level": "critical",
                                "affected_resource": ssid,
                                "protocol": "WiFi",
                                "cve_ids": ["CVE-2001-0534"],
                                "evidence": {"ssid": ssid, "security": security},
                                "remediation": "Upgrade to WPA2 or WPA3 encryption"
                            })
                        elif 'wpa ' in security.lower() and 'wpa2' not in security.lower():
                            findings.append({
                                "title": "WPA WiFi Encryption (Not WPA2/WPA3)",
                                "description": f"Connected to WiFi with outdated WPA encryption: {ssid}",
                                "category": "network",
                                "type": "weak_wifi",
                                "risk_level": "high",
                                "affected_resource": ssid,
                                "protocol": "WiFi",
                                "evidence": {"ssid": ssid, "security": security},
                                "remediation": "Upgrade to WPA2 or WPA3 encryption"
                            })

        except Exception:
            pass  # WiFi scan is best-effort

        return findings
