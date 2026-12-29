#!/usr/bin/env python3
"""
NetCrypt Deep Standalone Agent
Comprehensive vulnerability scanner requiring ONLY Python 3.6+
No external dependencies - uses only standard library
Performs deep scans comparable to full agent but without nmap/OpenSSL packages
"""

import socket
import ssl
import subprocess
import platform
import json
import os
import sys
import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime
from pathlib import Path
import uuid
import struct
import hashlib
import base64
import re
import time
import argparse
import sys

# ===== CONFIGURATION - AUTO-FILLED BY ADMIN DASHBOARD =====
ADMIN_URL = "http://192.168.1.8:8000"  # Will be replaced by frontend
API_KEY = "agent-api-key-change-this-in-production"  # Will be replaced by frontend
# ===========================================================

class DeepStandaloneAgent:
    """Comprehensive vulnerability scanner using only Python standard library"""

    def __init__(self):
        self.agent_id = str(uuid.uuid4())
        self.hostname = socket.gethostname()
        self.ip_address = self._get_local_ip()
        self.findings = []
        self.os_name = platform.system()
        self.os_version = platform.release()
        self.os_full = platform.platform()

    def _get_local_ip(self):
        """Get local IP address"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except:
            return "127.0.0.1"

    # ============ CRYPTO VULNERABILITY SCANNING ============

    def scan_ssl_certificates(self):
        """Scan for SSL/TLS vulnerabilities and cipher suites"""
        print("  [CRYPTO] Scanning SSL/TLS configurations...")
        
        target_ports = [443, 8443, 465, 993, 995, 3389] # Common SSL ports
        
        for port in target_ports:
            try:
                # 1. Connect and get Cipher/Protocol
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                
                with socket.create_connection((self.ip_address, port), timeout=2) as sock:
                    with context.wrap_socket(sock, server_hostname=self.ip_address) as ssock:
                        cipher_data = ssock.cipher()
                        cert = ssock.getpeercert(binary_form=True)
                        cipher_name = cipher_data[0]
                        protocol = cipher_data[1]
                        
                        # 2. Add finding with algorithm details for PQC analysis
                        self.findings.append({
                            "title": f"SSL/TLS Service: {cipher_name}",
                            "risk_level": "info",
                            "category": "crypto",
                            "type": "weak_algorithm",
                            "description": f"Port {port} uses {cipher_name} ({protocol}).",
                            "affected_resource": f"{self.ip_address}:{port}",
                            "port": port,
                            "protocol": protocol,
                            "encryption_algorithm": cipher_name,
                            "remediation": "Ensure quantum-safe algorithms are used (e.g. ML-KEM)",
                            "cve_ids": [],
                            "cwe_ids": []
                        })
                        
            except Exception:
                pass

        print(f"    → Found {len([f for f in self.findings if f['category'] == 'crypto'])} crypto issues")

    def _scan_ssl_on_port(self, host, port):
        """Scan SSL certificate on specific port"""
        try:
            # Create SSL context with Python stdlib only
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            # Allow all protocols to test for weak ones
            context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED

            with socket.create_connection((host, port), timeout=3) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    # Get certificate
                    cert = ssock.getpeercert()
                    protocol = ssock.version()
                    cipher = ssock.cipher()

                    # Check 1: Certificate expiration
                    if cert and 'notAfter' in cert:
                        self._check_cert_expiry(cert, host, port)

                    # Check 2: TLS protocol version
                    self._check_tls_version(protocol, host, port)

                    # Check 3: Weak cipher suites
                    if cipher:
                        self._check_cipher_strength(cipher, host, port)

                    # Check 4: Self-signed certificate
                    if cert:
                        self._check_self_signed(cert, host, port)

        except ssl.SSLError as e:
            # SSL errors might indicate vulnerabilities
            if 'SSLV3_ALERT_HANDSHAKE_FAILURE' not in str(e):
                self.findings.append({
                    "title": f"SSL/TLS Handshake Issue on port {port}",
                    "risk_level": "medium",
                    "category": "crypto",
                    "type": "weak_tls",
                    "type": "weak_tls",
                    "description": f"SSL/TLS handshake error: {str(e)[:100]}",
                    "affected_resource": f"{host}:{port}",
                    "remediation": "Review SSL/TLS configuration and ensure strong protocols enabled"
                })
        except (socket.timeout, ConnectionRefusedError, OSError):
            pass  # Port not open or not SSL

    def _check_cert_expiry(self, cert, host, port):
        """Check certificate expiration"""
        try:
            not_after = cert['notAfter']
            # Parse date: 'Jan 15 12:00:00 2025 GMT'
            expiry_date = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
            days_until_expiry = (expiry_date - datetime.utcnow()).days

            if days_until_expiry < 0:
                self.findings.append({
                    "title": f"Expired SSL Certificate on {host}:{port}",
                    "risk_level": "critical",
                    "category": "crypto",
                    "type": "expired_cert",
                    "description": f"Certificate expired {abs(days_until_expiry)} days ago on {expiry_date.strftime('%Y-%m-%d')}",
                    "affected_resource": f"{host}:{port}",
                    "port": port,
                    "remediation": "Renew SSL certificate immediately",
                    "cve_ids": [],
                    "cwe_ids": ["CWE-295"]
                })
            elif days_until_expiry < 7:
                self.findings.append({
                    "title": f"SSL Certificate Expiring Very Soon on {host}:{port}",
                    "risk_level": "high",
                    "category": "crypto",
                    "type": "expired_cert",
                    "description": f"Certificate expires in {days_until_expiry} days on {expiry_date.strftime('%Y-%m-%d')}",
                    "affected_resource": f"{host}:{port}",
                    "port": port,
                    "remediation": "Renew SSL certificate before expiration",
                    "cwe_ids": ["CWE-295"]
                })
            elif days_until_expiry < 30:
                self.findings.append({
                    "title": f"SSL Certificate Expiring Soon on {host}:{port}",
                    "risk_level": "medium",
                    "category": "crypto",
                    "type": "expired_cert",
                    "description": f"Certificate expires in {days_until_expiry} days on {expiry_date.strftime('%Y-%m-%d')}",
                    "affected_resource": f"{host}:{port}",
                    "port": port,
                    "remediation": "Plan to renew SSL certificate",
                    "cwe_ids": ["CWE-295"]
                })
        except:
            pass

    def _check_tls_version(self, protocol, host, port):
        """Check for deprecated TLS versions"""
        weak_protocols = {
            'SSLv2': ('critical', 'SSLv2 is completely insecure and broken', ['CVE-2016-0800']),
            'SSLv3': ('critical', 'SSLv3 is vulnerable to POODLE attack', ['CVE-2014-3566']),
            'TLSv1': ('high', 'TLS 1.0 is deprecated since 2020', []),
            'TLSv1.0': ('high', 'TLS 1.0 is deprecated since 2020', []),
            'TLSv1.1': ('high', 'TLS 1.1 is deprecated since 2020', []),
        }

        if protocol in weak_protocols:
            risk, desc, cves = weak_protocols[protocol]
            self.findings.append({
                "title": f"Weak TLS Protocol: {protocol} on {host}:{port}",
                "risk_level": risk,
                "category": "crypto",
                    "type": "weak_tls",
                "description": desc,
                "affected_resource": f"{host}:{port}",
                "port": port,
                "remediation": "Configure server to use TLS 1.2 or TLS 1.3 only",
                "cve_ids": cves,
                "cwe_ids": ["CWE-327"]
            })

    def _check_cipher_strength(self, cipher, host, port):
        """Check cipher suite strength"""
        if not cipher:
            return

        cipher_name = cipher[0] if isinstance(cipher, tuple) else str(cipher)
        cipher_upper = cipher_name.upper()

        # Critical weak ciphers
        critical_patterns = ['NULL', 'ANON', 'EXPORT', 'DES', 'RC4', 'MD5']
        for pattern in critical_patterns:
            if pattern in cipher_upper:
                self.findings.append({
                    "title": f"Critical Weak Cipher Suite: {cipher_name}",
                    "risk_level": "critical",
                    "category": "crypto",
                    "type": "weak_algorithm",
                    "description": f"Using critically weak cipher containing {pattern}",
                    "affected_resource": f"{host}:{port}",
                    "port": port,
                    "remediation": "Configure server to use strong cipher suites (AES-GCM, ChaCha20)",
                    "cwe_ids": ["CWE-327"]
                })
                return

        # High risk ciphers
        high_patterns = ['3DES', 'CBC3', 'IDEA']
        for pattern in high_patterns:
            if pattern in cipher_upper:
                self.findings.append({
                    "title": f"Weak Cipher Suite: {cipher_name}",
                    "risk_level": "high",
                    "category": "crypto",
                    "type": "weak_algorithm",
                    "description": f"Using deprecated cipher containing {pattern}",
                    "affected_resource": f"{host}:{port}",
                    "port": port,
                    "remediation": "Configure server to use modern cipher suites",
                    "cwe_ids": ["CWE-327"]
                })
                return

    def _check_self_signed(self, cert, host, port):
        """Check if certificate is self-signed"""
        try:
            issuer = cert.get('issuer', ())
            subject = cert.get('subject', ())

            # Simple check: compare issuer and subject
            issuer_str = str(issuer)
            subject_str = str(subject)

            if issuer_str == subject_str:
                self.findings.append({
                    "title": f"Self-Signed Certificate on {host}:{port}",
                    "risk_level": "medium",
                    "category": "crypto",
                    "type": "self_signed_cert",
                    "description": "Certificate is self-signed, not issued by trusted CA",
                    "affected_resource": f"{host}:{port}",
                    "port": port,
                    "remediation": "Obtain certificate from trusted Certificate Authority",
                    "cwe_ids": ["CWE-295"]
                })
        except:
            pass

    # ============ NETWORK VULNERABILITY SCANNING ============

    def scan_network_ports(self):
        """Comprehensive port scanning using pure Python sockets"""
        print("  [NETWORK] Scanning network ports and services...")

        # Comprehensive port list covering common services
        important_ports = [
            # Critical insecure services
            21, 23, 69, 513, 514,
            # Common services
            22, 25, 80, 110, 143, 443, 445,
            # Databases
            1433, 1521, 3306, 5432, 6379, 27017, 9200,
            # Remote access
            3389, 5900, 5985, 5986,
            # Web alternates
            8000, 8080, 8443, 8888, 9090,
            # Other
            53, 161, 389, 636, 2049, 5000
        ]

        for port in important_ports:
            self._scan_port(self.ip_address, port)

        print(f"    → Found {len([f for f in self.findings if f['category'] == 'network'])} network issues")

    def _scan_port(self, host, port):
        """Scan individual port and check for vulnerabilities"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            result = sock.connect_ex((host, port))
            sock.close()

            if result == 0:  # Port is open
                self._check_port_vulnerability(host, port)
        except:
            pass

    def _check_port_vulnerability(self, host, port):
        """Check if open port represents a security risk"""

        # Critical risk ports
        critical_services = {
            21: ("FTP", "Transmits credentials in plaintext", "Use SFTP (port 22) or FTPS", ["CWE-319"]),
            23: ("Telnet", "All data transmitted in plaintext", "Use SSH (port 22) instead", ["CWE-319"]),
            69: ("TFTP", "No authentication, plaintext transfer", "Use SFTP or disable", ["CWE-306", "CWE-319"]),
            513: ("rlogin", "Unencrypted remote login", "Use SSH instead", ["CWE-319"]),
            514: ("rsh", "Unencrypted remote shell", "Use SSH instead", ["CWE-319"]),
        }

        # High risk ports
        high_risk_services = {
            80: ("HTTP", "Unencrypted web traffic", "Use HTTPS (port 443)", ["CWE-319"]),
            110: ("POP3", "Email credentials in plaintext", "Use POP3S (port 995)", ["CWE-319"]),
            143: ("IMAP", "Email credentials in plaintext", "Use IMAPS (port 993)", ["CWE-319"]),
            445: ("SMB", "File sharing - EternalBlue vulnerability if unpatched", "Disable SMBv1, apply patches", ["CVE-2017-0144"]),
            3306: ("MySQL", "Database exposed to network", "Bind to localhost or use VPN", ["CWE-1188"]),
            5432: ("PostgreSQL", "Database exposed to network", "Bind to localhost or use VPN", ["CWE-1188"]),
            6379: ("Redis", "Cache/DB exposed without auth", "Bind to localhost, enable auth", ["CWE-306"]),
            27017: ("MongoDB", "Database exposed to network", "Bind to localhost, enable auth", ["CWE-306", "CWE-1188"]),
            9200: ("Elasticsearch", "Search engine exposed", "Bind to localhost, enable security", ["CWE-306"]),
        }

        # Medium risk ports
        medium_risk_services = {
            3389: ("RDP", "Remote Desktop - brute force target", "Use VPN, enable NLA, strong passwords", ["CVE-2019-0708"]),
            5900: ("VNC", "Often weak authentication", "Use SSH tunnel or VPN", ["CWE-287"]),
            161: ("SNMP", "Network management - info disclosure", "Use SNMPv3 with encryption", ["CWE-319"]),
            1433: ("MS SQL Server", "Database exposed", "Bind to localhost or firewall", ["CWE-1188"]),
            5985: ("WinRM HTTP", "Windows Remote Management unencrypted", "Use WinRM HTTPS (5986)", ["CWE-319"]),
        }

        if port in critical_services:
            name, desc, remedy, cwes = critical_services[port]
            self.findings.append({
                "title": f"Critical Insecure Service: {name} (port {port})",
                "risk_level": "critical",
                "category": "network",
                    "type": "unencrypted_service",
                "description": desc,
                "affected_resource": f"{host}:{port}",
                "port": port,
                "remediation": remedy,
                "cwe_ids": cwes
            })

        elif port in high_risk_services:
            name, desc, remedy, ids = high_risk_services[port]
            cves = [i for i in ids if i.startswith('CVE')]
            cwes = [i for i in ids if i.startswith('CWE')]
            self.findings.append({
                "title": f"High Risk Service: {name} (port {port})",
                "risk_level": "high",
                "category": "network",
                    "type": "open_port",
                "description": desc,
                "affected_resource": f"{host}:{port}",
                "port": port,
                "remediation": remedy,
                "cve_ids": cves,
                "cwe_ids": cwes
            })

        elif port in medium_risk_services:
            name, desc, remedy, ids = medium_risk_services[port]
            cves = [i for i in ids if i.startswith('CVE')]
            cwes = [i for i in ids if i.startswith('CWE')]
            self.findings.append({
                "title": f"Exposed Service: {name} (port {port})",
                "risk_level": "medium",
                "category": "network",
                    "type": "open_port",
                "description": desc,
                "affected_resource": f"{host}:{port}",
                "port": port,
                "remediation": remedy,
                "cve_ids": cves,
                "cwe_ids": cwes
            })

    def check_firewall(self):
        """Check firewall status"""
        print("  [NETWORK] Checking firewall configuration...")

        try:
            if self.os_name == "Darwin":  # macOS
                result = subprocess.run(['pfctl', '-s', 'info'],
                                      capture_output=True, text=True, timeout=5)
                if result.returncode != 0 or 'Disabled' in result.stdout or 'Status: Disabled' in result.stdout:
                    self.findings.append({
                        "title": "Firewall Disabled on macOS",
                        "risk_level": "medium",
                        "category": "network",
                    "type": "weak_firewall",
                        "description": "macOS packet filter (pf) firewall is disabled",
                        "affected_resource": "Firewall",
                        "remediation": "Enable firewall: System Preferences > Security & Privacy > Firewall",
                        "cwe_ids": ["CWE-16"]
                    })

            elif self.os_name == "Linux":
                # Try ufw
                try:
                    result = subprocess.run(['ufw', 'status'],
                                          capture_output=True, text=True, timeout=5)
                    if 'inactive' in result.stdout.lower():
                        self.findings.append({
                            "title": "Firewall Disabled on Linux",
                            "risk_level": "high",
                            "category": "network",
                    "type": "weak_firewall",
                            "description": "UFW firewall is inactive",
                            "affected_resource": "Firewall",
                            "remediation": "Enable firewall: sudo ufw enable",
                            "cwe_ids": ["CWE-16"]
                        })
                except FileNotFoundError:
                    pass  # ufw not installed

            elif self.os_name == "Windows":
                result = subprocess.run(['netsh', 'advfirewall', 'show', 'allprofiles', 'state'],
                                      capture_output=True, text=True, timeout=5)
                if 'OFF' in result.stdout.upper():
                    self.findings.append({
                        "title": "Windows Firewall Disabled",
                        "risk_level": "high",
                        "category": "network",
                    "type": "weak_firewall",
                        "description": "Windows Defender Firewall is turned off",
                        "affected_resource": "Firewall",
                        "remediation": "Enable Windows Defender Firewall in Control Panel",
                        "cwe_ids": ["CWE-16"]
                    })
        except:
            pass

    def check_wifi_security(self):
        """Check WiFi security (macOS/Linux)"""
        print("  [NETWORK] Checking WiFi security...")

        try:
            if self.os_name == "Darwin":  # macOS
                result = subprocess.run(['/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport', '-I'],
                                      capture_output=True, text=True, timeout=5)

                if result.returncode == 0:
                    output = result.stdout
                    ssid_match = re.search(r'SSID: (.+)', output)
                    security_match = re.search(r'link auth: (.+)', output)

                    if ssid_match and security_match:
                        ssid = ssid_match.group(1).strip()
                        security = security_match.group(1).strip().lower()

                        if 'none' in security or 'open' in security:
                            self.findings.append({
                                "title": f"Connected to Open WiFi Network: {ssid}",
                                "risk_level": "critical",
                                "category": "network",
                    "type": "weak_wifi",
                                "description": "Connected to unencrypted WiFi - all traffic visible",
                                "affected_resource": ssid,
                                "remediation": "Connect to WPA2/WPA3 encrypted network",
                                "cwe_ids": ["CWE-319"]
                            })
                        elif 'wep' in security:
                            self.findings.append({
                                "title": f"Connected to WEP WiFi Network: {ssid}",
                                "risk_level": "critical",
                                "category": "network",
                    "type": "weak_wifi",
                                "description": "WEP encryption is broken and can be cracked in minutes",
                                "affected_resource": ssid,
                                "remediation": "Upgrade to WPA2 or WPA3 encryption",
                                "cve_ids": ["CVE-2001-0534"],
                                "cwe_ids": ["CWE-327"]
                            })
                        elif 'wpa' in security and 'wpa2' not in security and 'wpa3' not in security:
                            self.findings.append({
                                "title": f"Connected to WPA WiFi Network: {ssid}",
                                "risk_level": "high",
                                "category": "network",
                    "type": "weak_wifi",
                                "description": "WPA (TKIP) is vulnerable to attacks",
                                "affected_resource": ssid,
                                "remediation": "Upgrade to WPA2 or WPA3",
                                "cve_ids": ["CVE-2008-3826"],
                                "cwe_ids": ["CWE-327"]
                            })
        except:
            pass

    # ============ HOST VULNERABILITY SCANNING ============

    def scan_os_version(self):
        """Check for end-of-life or outdated OS versions"""
        print("  [HOST] Checking operating system version...")

        os_eol_data = {
            "Darwin": {  # macOS
                "10.13": ("2020-11-12", "High Sierra"),
                "10.14": ("2021-10-25", "Mojave"),
                "10.15": ("2022-09-12", "Catalina"),
                "11": ("2023-09-26", "Big Sur"),
            },
            "Windows": {
                "7": ("2020-01-14", "Windows 7"),
                "8": ("2016-01-12", "Windows 8"),
                "8.1": ("2023-01-10", "Windows 8.1"),
                "10": ("2025-10-14", "Windows 10"),
            },
            "Linux": {
                "16.04": ("2021-04-30", "Ubuntu 16.04"),
                "18.04": ("2023-04-30", "Ubuntu 18.04"),
            }
        }

        if self.os_name in os_eol_data:
            for version_key, (eol_date, name) in os_eol_data[self.os_name].items():
                if version_key in self.os_version or version_key in self.os_full:
                    eol_datetime = datetime.strptime(eol_date, "%Y-%m-%d")
                    if datetime.now() > eol_datetime:
                        days_past_eol = (datetime.now() - eol_datetime).days
                        self.findings.append({
                            "title": f"End-of-Life Operating System: {name}",
                            "risk_level": "critical",
                            "category": "host",
                    "type": "outdated_os",
                            "description": f"OS reached end-of-life {days_past_eol} days ago on {eol_date}. No longer receives security updates.",
                            "affected_resource": "Operating System",
                            "remediation": f"Upgrade to supported version of {self.os_name}",
                            "cwe_ids": ["CWE-1104"]
                        })
                        return

    def check_outdated_software(self):
        """Check for outdated software packages"""
        print("  [HOST] Checking for outdated software...")

        try:
            if self.os_name == "Darwin":  # macOS
                result = subprocess.run(['brew', 'outdated'],
                                      capture_output=True, text=True, timeout=30)
                if result.returncode == 0 and result.stdout.strip():
                    packages = result.stdout.strip().split('\n')
                    if len(packages) > 0:
                        self.findings.append({
                            "title": f"Outdated Software: {len(packages)} packages need updates",
                            "risk_level": "medium",
                            "category": "host",
                    "type": "outdated_software",
                            "description": f"{len(packages)} Homebrew packages have available updates",
                            "affected_resource": "Installed Software",
                            "remediation": "Update packages: brew upgrade",
                            "cwe_ids": ["CWE-1104"]
                        })

            elif self.os_name == "Linux":
                # Try apt
                try:
                    result = subprocess.run(['apt', 'list', '--upgradable'],
                                          capture_output=True, text=True, timeout=30)
                    if result.returncode == 0:
                        lines = [l for l in result.stdout.split('\n') if 'upgradable' in l.lower()]
                        if len(lines) > 0:
                            self.findings.append({
                                "title": f"Outdated Software: {len(lines)} packages need updates",
                                "risk_level": "medium",
                                "category": "host",
                    "type": "outdated_software",
                                "description": f"{len(lines)} packages have available updates",
                                "affected_resource": "Installed Software",
                                "remediation": "Update packages: sudo apt update && sudo apt upgrade",
                                "cwe_ids": ["CWE-1104"]
                            })
                except FileNotFoundError:
                    pass
        except:
            pass

    def check_system_configuration(self):
        """Check for system misconfigurations"""
        print("  [HOST] Checking system configuration...")

        try:
            if self.os_name == "Windows":
                # Check SMBv1
                result = subprocess.run(['powershell', '-Command',
                                       'Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol'],
                                      capture_output=True, text=True, timeout=10)
                if 'Enabled' in result.stdout:
                    self.findings.append({
                        "title": "SMBv1 Enabled - EternalBlue Vulnerability",
                        "risk_level": "critical",
                        "category": "host",
                    "type": "misconfiguration",
                        "description": "SMBv1 protocol is enabled, vulnerable to EternalBlue and other attacks",
                        "affected_resource": "SMB Protocol",
                        "remediation": "Disable SMBv1: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol",
                        "cve_ids": ["CVE-2017-0144"],
                        "cwe_ids": ["CWE-16"]
                    })

                # Check Windows Defender
                result = subprocess.run(['powershell', '-Command', 'Get-MpComputerStatus'],
                                      capture_output=True, text=True, timeout=10)
                if 'RealTimeProtectionEnabled' in result.stdout and 'False' in result.stdout:
                    self.findings.append({
                        "title": "Windows Defender Real-Time Protection Disabled",
                        "risk_level": "high",
                        "category": "host",
                    "type": "misconfiguration",
                        "description": "Real-time malware protection is turned off",
                        "affected_resource": "Windows Defender",
                        "remediation": "Enable Windows Defender real-time protection",
                        "cwe_ids": ["CWE-16"]
                    })

            elif self.os_name == "Linux":
                # Check SSH config
                try:
                    with open('/etc/ssh/sshd_config', 'r') as f:
                        ssh_config = f.read()

                    if re.search(r'^\s*PermitRootLogin\s+yes', ssh_config, re.MULTILINE):
                        self.findings.append({
                            "title": "SSH Root Login Permitted",
                            "risk_level": "high",
                            "category": "host",
                    "type": "weak_ssh",
                            "description": "SSH is configured to allow direct root login",
                            "affected_resource": "/etc/ssh/sshd_config",
                            "remediation": "Set 'PermitRootLogin no' in /etc/ssh/sshd_config",
                            "cwe_ids": ["CWE-284"]
                        })

                    if re.search(r'^\s*PasswordAuthentication\s+yes', ssh_config, re.MULTILINE):
                        self.findings.append({
                            "title": "SSH Password Authentication Enabled",
                            "risk_level": "medium",
                            "category": "host",
                    "type": "weak_ssh",
                            "description": "SSH allows password authentication, susceptible to brute-force",
                            "affected_resource": "/etc/ssh/sshd_config",
                            "remediation": "Use key-based auth: Set 'PasswordAuthentication no'",
                            "cwe_ids": ["CWE-287"]
                        })
                except (FileNotFoundError, PermissionError):
                    pass

                # Check SELinux
                try:
                    result = subprocess.run(['getenforce'],
                                          capture_output=True, text=True, timeout=5)
                    if result.returncode == 0:
                        status = result.stdout.strip().lower()
                        if status in ['disabled', 'permissive']:
                            self.findings.append({
                                "title": f"SELinux {status.title()}",
                                "risk_level": "medium",
                                "category": "host",
                    "type": "misconfiguration",
                                "description": "SELinux is not in enforcing mode",
                                "affected_resource": "SELinux",
                                "remediation": "Enable SELinux in enforcing mode",
                                "cwe_ids": ["CWE-16"]
                            })
                except FileNotFoundError:
                    pass

            elif self.os_name == "Darwin":  # macOS
                # Check FileVault
                result = subprocess.run(['fdesetup', 'status'],
                                      capture_output=True, text=True, timeout=5)
                if 'FileVault is Off' in result.stdout:
                    self.findings.append({
                        "title": "FileVault Disk Encryption Disabled",
                        "risk_level": "medium",
                        "category": "host",
                    "type": "misconfiguration",
                        "description": "Full disk encryption is not enabled",
                        "affected_resource": "FileVault",
                        "remediation": "Enable FileVault: System Preferences > Security & Privacy",
                        "cwe_ids": ["CWE-311"]
                    })
        except:
            pass

    # ============ MAIN SCAN ORCHESTRATION ============

    def run_scan(self):
        """Execute complete vulnerability scan"""
        print("\n" + "="*70)
        print("NetCrypt Deep Standalone Agent - Comprehensive Security Scan")
        print("="*70)
        print(f"Agent ID:   {self.agent_id}")
        print(f"Hostname:   {self.hostname}")
        print(f"IP Address: {self.ip_address}")
        print(f"OS:         {self.os_full}")
        print(f"Timestamp:  {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}")
        print("="*70)

        scan_started = datetime.utcnow()

        # Phase 1: Crypto Scanning
        print("\n[1/5] Cryptographic Vulnerability Scanning")
        self.scan_ssl_certificates()

        # Phase 2: Network Scanning
        print("\n[2/5] Network Vulnerability Scanning")
        self.scan_network_ports()
        self.check_firewall()
        self.check_wifi_security()

        # Phase 3: Host Scanning
        print("\n[3/5] Host Vulnerability Scanning")
        self.scan_os_version()
        self.check_outdated_software()
        self.check_system_configuration()

        scan_completed = datetime.utcnow()

        # Phase 4: Analysis
        print("\n[4/5] Analyzing Results")
        risk_counts = self._count_by_risk()

        print(f"    Analysis Complete:")
        print(f"      Critical: {risk_counts['critical']}")
        print(f"      High:     {risk_counts['high']}")
        print(f"      Medium:   {risk_counts['medium']}")
        print(f"      Low:      {risk_counts['low']}")
        print(f"      Info:     {risk_counts['info']}")

        # Phase 5: Reporting
        print("\n[5/5] Generating Reports and Submitting")

        # Create scan result
        scan_result = {
            "agent_id": self.agent_id,
            "agent_hostname": self.hostname,
            "agent_ip": self.ip_address,
            "scan_id": str(uuid.uuid4()),
            "scan_started_at": scan_started.isoformat(),
            "scan_completed_at": scan_completed.isoformat(),
            "vulnerabilities": [self._format_finding(f) for f in self.findings],
            "total_vulnerabilities": len(self.findings),
            "critical_count": risk_counts["critical"],
            "high_count": risk_counts["high"],
            "medium_count": risk_counts["medium"],
            "low_count": risk_counts["low"],
            "info_count": risk_counts["info"],
            "scanned_services": [],
            "scanned_ports": list(set([f.get('port') for f in self.findings if f.get('port')])),
            "os_info": {
                "os": self.os_name,
                "version": self.os_version,
                "platform": self.os_full
            }
        }

        # Save local report
        self._save_local_report(scan_result)

        # Submit to admin server
        if ADMIN_URL:
            self._submit_to_admin(scan_result)

        # Print summary
        duration = (scan_completed - scan_started).total_seconds()
        print("\n" + "="*70)
        print("Scan Complete!")
        print("="*70)
        print(f"Duration:             {duration:.2f} seconds")
        print(f"Total Vulnerabilities: {len(self.findings)}")
        print(f"  Critical: {risk_counts['critical']}")
        print(f"  High:     {risk_counts['high']}")
        print(f"  Medium:   {risk_counts['medium']}")
        print(f"  Low:      {risk_counts['low']}")
        print("="*70)

        return scan_result

    def _count_by_risk(self):
        """Count findings by risk level"""
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for finding in self.findings:
            risk = finding.get("risk_level", "info")
            if risk in counts:
                counts[risk] += 1
        return counts

    def _submit_to_admin(self, scan_result):
        """Submit scan results to admin server"""
        print("  [REPORTING] Submitting results to admin server...")
        try:
            url = f"{ADMIN_URL}/api/v1/scans/submit"
            data = json.dumps(scan_result).encode('utf-8')
            
            headers = {
                'Content-Type': 'application/json',
                'X-API-Key': API_KEY
            }
            
            req = urllib.request.Request(url, data=data, headers=headers, method='POST')
            with urllib.request.urlopen(req) as response:
                if response.status == 200:
                    print("    ✓ Results submitted successfully")
                    return True
                else:
                    print(f"    ✗ Failed to submit results: HTTP {response.status}")
                    return False
        except urllib.error.URLError as e:
            print(f"    ✗ Connection error: {e}")
            return False
        except Exception as e:
            print(f"    ✗ Error submitting results: {e}")
            return False

    def _save_local_report(self, scan_result):
        """Save report to local JSON file"""
        try:
            report_dir = "reports"
            if not os.path.exists(report_dir):
                os.makedirs(report_dir)
                
            filename = f"{report_dir}/scan_{scan_result['scan_id']}.json"
            with open(filename, 'w') as f:
                json.dump(scan_result, f, indent=2)
            print(f"    ✓ Local report saved to {filename}")
        except Exception as e:
            print(f"    ✗ Failed to save local report: {e}")

    # ============ DAEMON MODE ============

    def register_agent(self):
        """Register agent with admin server"""
        print(f"Registering agent {self.agent_id} with admin server...")
        try:
            url = f"{ADMIN_URL}/api/v1/agents/register"
            
            payload = {
                "agent_id": self.agent_id,
                "hostname": self.hostname,
                "ip_address": self.ip_address,
                "status": "online",
                "last_seen": datetime.utcnow().isoformat(),
                "current_scan_id": None,
                "total_scans_completed": 0
            }
            
            data = json.dumps(payload).encode('utf-8')
            headers = {
                'Content-Type': 'application/json',
                'X-API-Key': API_KEY
            }
            
            req = urllib.request.Request(url, data=data, headers=headers, method='POST')
            with urllib.request.urlopen(req) as response:
                if response.status == 200:
                    print("  ✓ Agent registered successfully")
                    return True
        except Exception as e:
            print(f"  ✗ Registration failed: {e}")
        return False

    def send_heartbeat(self):
        """Send heartbeat to admin server"""
        try:
            url = f"{ADMIN_URL}/api/v1/agents/{self.agent_id}/heartbeat"
            headers = {'X-API-Key': API_KEY}
            
            req = urllib.request.Request(url, headers=headers, method='POST')
            with urllib.request.urlopen(req) as response:
                return response.status == 200
        except:
            return False

    def check_for_jobs(self):
        """Check for pending scan jobs"""
        try:
            url = f"{ADMIN_URL}/api/v1/agents/{self.agent_id}/jobs/pending"
            headers = {'X-API-Key': API_KEY}
            
            req = urllib.request.Request(url, headers=headers, method='GET')
            with urllib.request.urlopen(req) as response:
                if response.status == 200:
                    data = json.loads(response.read().decode('utf-8'))
                    return data
        except Exception as e:
            print(f"Error checking jobs: {e}")
        return []

    def update_job_status(self, job_id, status, error_message=None):
        """Update job status"""
        try:
            url = f"{ADMIN_URL}/api/v1/agents/{self.agent_id}/jobs/{job_id}"
            
            payload = {"status": status}
            if error_message:
                payload["error_message"] = error_message
                
            data = json.dumps(payload).encode('utf-8')
            headers = {
                'Content-Type': 'application/json',
                'X-API-Key': API_KEY
            }
            
            req = urllib.request.Request(url, data=data, headers=headers, method='PUT')
            with urllib.request.urlopen(req) as response:
                return response.status == 200
        except Exception as e:
            print(f"Error updating job status: {e}")
            return False

    def _format_finding(self, finding):
        """Format finding for API submission"""
        return {
            "title": finding.get("title", "Unknown Vulnerability"),
            "description": finding.get("description", ""),
            "category": finding.get("category", "host"),
            "type": finding.get("type", "misconfiguration"),
            "risk_level": finding.get("risk_level", "info"),
            "affected_resource": finding.get("affected_resource", "unknown"),
            "port": finding.get("port"),
            "remediation": finding.get("remediation", "Review and remediate"),
            "cve_ids": finding.get("cve_ids", []),
            "cwe_ids": finding.get("cwe_ids", []),
            "nist_references": [],
            "evidence": {},
            "discovered_at": datetime.utcnow().isoformat(),
            "scanner_module": "deep_standalone_scanner",
            "confidence": 1.0
        }

    def run_daemon_mode(self):
        """Run agent in daemon mode"""
        print("\n" + "="*60)
        print("NetCrypt Agent - Daemon Mode Starting")
        print("="*60)
        print(f"Agent ID: {self.agent_id}")
        print(f"Server:   {ADMIN_URL}")
        
        # Initial registration
        if not self.register_agent():
            print("Warning: Initial registration failed. Will retry in loop.")
            
        last_heartbeat = 0
        heartbeat_interval = 30
        poll_interval = 5
        
        print("\nWaiting for scan jobs...")
        
        try:
            while True:
                current_time = time.time()
                
                # 1. Heartbeat
                if current_time - last_heartbeat > heartbeat_interval:
                    if self.send_heartbeat():
                        last_heartbeat = current_time
                    else:
                        # If heartbeat fails, try re-registering
                        self.register_agent()
                
                # 2. Poll for jobs
                jobs = self.check_for_jobs()
                
                for job in jobs:
                    job_id = job['id']
                    print(f"\n[JOB] Received scan job: {job_id}")
                    
                    # Update status to RUNNING
                    self.update_job_status(job_id, "running")
                    
                    try:
                        # Clear previous findings
                        self.findings = []
                        
                        # run_scan returns the result dict
                        # We don't want it to print everything to stdout in daemon mode ideally, 
                        # but for now let it print.
                        scan_result = self.run_scan()
                        
                        # Update status to COMPLETED
                        if scan_result:
                            self.update_job_status(job_id, "completed")
                            print(f"[JOB] Job {job_id} completed successfully")
                        else:
                            self.update_job_status(job_id, "failed", "Scan failed to produce results")
                            
                    except Exception as e:
                        print(f"[JOB] Job failed: {e}")
                        self.update_job_status(job_id, "failed", str(e))
                        
                    print("\nWaiting for scan jobs...")
                
                time.sleep(poll_interval)
                
        except KeyboardInterrupt:
            print("\nDaemon execution stopped.")


    # ============ PERSISTENCE ============

    def install_service(self):
        """Install agent as a persistent service"""
        print(f"Installing NetCrypt Agent persistence for {self.os_name}...")
        
        script_path = os.path.abspath(sys.argv[0])
        python_path = sys.executable
        
        try:
            if self.os_name == "Darwin":  # macOS
                self._install_macos(python_path, script_path)
            elif self.os_name == "Linux":
                self._install_linux(python_path, script_path)
            elif self.os_name == "Windows":
                self._install_windows(python_path, script_path)
            else:
                print(f"✗ Auto-installation not supported for {self.os_name}")
                return False
                
            print("✓ Installation successful. Agent will start automatically on boot/login.")
            return True
        except Exception as e:
            print(f"✗ Installation failed: {e}")
            return False

    def uninstall_service(self):
        """Remove agent persistence"""
        print(f"Removing NetCrypt Agent persistence for {self.os_name}...")
        
        try:
            if self.os_name == "Darwin":  # macOS
                self._uninstall_macos()
            elif self.os_name == "Linux":
                self._uninstall_linux()
            elif self.os_name == "Windows":
                self._uninstall_windows()
            
            print("✓ Uninstallation successful.")
            return True
        except Exception as e:
            print(f"✗ Uninstallation failed: {e}")
            return False

    def _install_macos(self, python_path, script_path):
        """Install LaunchAgent for macOS"""
        plist_content = f'''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.netcrypt.agent</string>
    <key>ProgramArguments</key>
    <array>
        <string>{python_path}</string>
        <string>{script_path}</string>
        <string>--daemon</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/tmp/netcrypt_agent.log</string>
    <key>StandardErrorPath</key>
    <string>/tmp/netcrypt_agent.err</string>
</dict>
</plist>'''
        
        agent_dir = os.path.expanduser("~/Library/LaunchAgents")
        if not os.path.exists(agent_dir):
            os.makedirs(agent_dir)
            
        plist_path = os.path.join(agent_dir, "com.netcrypt.agent.plist")
        
        with open(plist_path, "w") as f:
            f.write(plist_content)
            
        # Load the job
        subprocess.run(["launchctl", "unload", plist_path], capture_output=True)
        subprocess.run(["launchctl", "load", plist_path], check=True)
        print(f"  ✓ Created {plist_path}")

    def _uninstall_macos(self):
        """Remove LaunchAgent for macOS"""
        plist_path = os.path.expanduser("~/Library/LaunchAgents/com.netcrypt.agent.plist")
        if os.path.exists(plist_path):
            subprocess.run(["launchctl", "unload", plist_path], capture_output=True)
            os.remove(plist_path)
            print(f"  ✓ Removed {plist_path}")
        else:
            print("  ! Service not found")

    def _install_linux(self, python_path, script_path):
        """Install systemd user service for Linux"""
        # Escape spaces for systemd
        safe_python_path = f'"{python_path}"' if " " in python_path else python_path
        safe_script_path = f'"{script_path}"' if " " in script_path or "(" in script_path else script_path
        
        service_content = f'''[Unit]
Description=NetCrypt Vulnerability Agent
After=network.target

[Service]
ExecStart={safe_python_path} {safe_script_path} --daemon
Restart=always
RestartSec=10

[Install]
WantedBy=default.target
'''
        
        systemd_dir = os.path.expanduser("~/.config/systemd/user")
        if not os.path.exists(systemd_dir):
            os.makedirs(systemd_dir)
            
        service_path = os.path.join(systemd_dir, "netcrypt-agent.service")
        
        with open(service_path, "w") as f:
            f.write(service_content)
            
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=True)
        subprocess.run(["systemctl", "--user", "enable", "netcrypt-agent"], check=True)
        subprocess.run(["systemctl", "--user", "start", "netcrypt-agent"], check=True)
        print(f"  ✓ Created {service_path}")

    def _uninstall_linux(self):
        """Remove systemd user service for Linux"""
        service_path = os.path.expanduser("~/.config/systemd/user/netcrypt-agent.service")
        
        try:
            subprocess.run(["systemctl", "--user", "stop", "netcrypt-agent"], capture_output=True)
            subprocess.run(["systemctl", "--user", "disable", "netcrypt-agent"], capture_output=True)
        except:
            pass
            
        if os.path.exists(service_path):
            os.remove(service_path)
            subprocess.run(["systemctl", "--user", "daemon-reload"])
            print(f"  ✓ Removed {service_path}")

    def _install_windows(self, python_path, script_path):
        """Add to User Registry Run key for Windows"""
        import winreg
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, 
                           r"Software\Microsoft\Windows\CurrentVersion\Run", 
                           0, winreg.KEY_SET_VALUE)
        # Use pythonw.exe if available to hide window, otherwise python.exe
        python_dir = os.path.dirname(python_path)
        pythonw = os.path.join(python_dir, "pythonw.exe")
        exe = pythonw if os.path.exists(pythonw) else python_path
        
        # Quote paths to handle spaces
        cmd = f'"{exe}" "{script_path}" --daemon'
        winreg.SetValueEx(key, "NetCryptAgent", 0, winreg.REG_SZ, cmd)
        winreg.CloseKey(key)
        print("  ✓ Added to Registry Run key")

    def _uninstall_windows(self):
        """Remove from User Registry Run key for Windows"""
        import winreg
        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, 
                               r"Software\Microsoft\Windows\CurrentVersion\Run", 
                               0, winreg.KEY_SET_VALUE)
            winreg.DeleteValue(key, "NetCryptAgent")
            winreg.CloseKey(key)
            print("  ✓ Removed from Registry")
        except FileNotFoundError:
            print("  ! Registry key not found")


def main():
    parser = argparse.ArgumentParser(description='NetCrypt Standalone Agent')
    parser.add_argument('--daemon', action='store_true', help='Run in daemon mode to accept remote commands')
    parser.add_argument('--install', action='store_true', help='Install agent to run automatically on boot')
    parser.add_argument('--uninstall', action='store_true', help='Remove agent persistence')
    args = parser.parse_args()

    agent = DeepStandaloneAgent()
    
    if args.install:
        agent.install_service()
    elif args.uninstall:
        agent.uninstall_service()
    elif args.daemon:
        agent.run_daemon_mode()
    else:
        agent.run_scan()

if __name__ == "__main__":
    main()
