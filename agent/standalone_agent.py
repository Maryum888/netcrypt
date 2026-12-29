#!/usr/bin/env python3
"""
NetCrypt Standalone Agent
Single-file vulnerability scanner that requires only Python 3.6+
No external dependencies needed - uses only standard library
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
from datetime import datetime
from pathlib import Path
import uuid

# Configuration - EDIT THESE VALUES
ADMIN_URL = "http://192.168.1.8:8000"  # Your admin server IP
API_KEY = "agent-api-key-change-this-in-production"  # Match your backend API key

class StandaloneAgent:
    """Lightweight vulnerability scanner using only Python standard library"""

    def __init__(self):
        self.agent_id = str(uuid.uuid4())
        self.hostname = socket.gethostname()
        self.ip_address = self._get_local_ip()
        self.findings = []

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

    def _init_database(self):
        """Initialize local SQLite database"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            # Create scans table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    scan_started_at TEXT NOT NULL,
                    scan_completed_at TEXT NOT NULL,
                    total_vulnerabilities INTEGER,
                    critical_count INTEGER,
                    high_count INTEGER,
                    medium_count INTEGER,
                    low_count INTEGER,
                    submitted_to_admin INTEGER DEFAULT 0,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            ''')

            # Create vulnerabilities table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS vulnerabilities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    category TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    affected_resource TEXT NOT NULL,
                    remediation TEXT NOT NULL,
                    discovered_at TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scans (scan_id)
                )
            ''')

            conn.commit()
            conn.close()
        except Exception as e:
            print(f"Warning: Could not initialize database: {e}")

    def _save_to_database(self, scan_result):
        """Save scan result to local SQLite database"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            # Insert scan record
            cursor.execute('''
                INSERT INTO scans (
                    scan_id, agent_id, hostname, ip_address,
                    scan_started_at, scan_completed_at,
                    total_vulnerabilities, critical_count, high_count,
                    medium_count, low_count, submitted_to_admin
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
            ''', (
                scan_result['scan_id'],
                scan_result['agent_id'],
                scan_result['agent_hostname'],
                scan_result['agent_ip'],
                scan_result['scan_started_at'],
                scan_result['scan_completed_at'],
                scan_result['total_vulnerabilities'],
                scan_result['critical_count'],
                scan_result['high_count'],
                scan_result['medium_count'],
                scan_result['low_count']
            ))

            # Insert vulnerability records
            for vuln in scan_result['vulnerabilities']:
                cursor.execute('''
                    INSERT INTO vulnerabilities (
                        scan_id, title, description, category,
                        risk_level, affected_resource, remediation, discovered_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    scan_result['scan_id'],
                    vuln['title'],
                    vuln['description'],
                    vuln['category'],
                    vuln['risk_level'],
                    vuln['affected_resource'],
                    vuln['remediation'],
                    vuln['discovered_at']
                ))

            conn.commit()
            conn.close()
            print(f"✓ Saved to local database: {self.db_path}")
            return True
        except Exception as e:
            print(f"✗ Failed to save to database: {e}")
            return False

    def scan_ssl_certificate(self, host, port=443):
        """Scan SSL/TLS certificate"""
        print(f"  Checking SSL on {host}:{port}...")
        findings = []

        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with socket.create_connection((host, port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    protocol = ssock.version()

                    # Check certificate expiration
                    if cert:
                        not_after = cert.get('notAfter')
                        if not_after:
                            import ssl as ssl_module
                            from datetime import datetime
                            expiry_date = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
                            days_until_expiry = (expiry_date - datetime.now()).days

                            if days_until_expiry < 0:
                                findings.append({
                                    "title": f"Expired SSL Certificate on {host}:{port}",
                                    "risk_level": "critical",
                                    "category": "crypto",
                                    "description": f"Certificate expired {abs(days_until_expiry)} days ago",
                                    "affected_resource": f"{host}:{port}",
                                    "remediation": "Renew SSL certificate immediately"
                                })
                            elif days_until_expiry < 30:
                                findings.append({
                                    "title": f"SSL Certificate Expiring Soon on {host}:{port}",
                                    "risk_level": "high" if days_until_expiry < 7 else "medium",
                                    "category": "crypto",
                                    "description": f"Certificate expires in {days_until_expiry} days",
                                    "affected_resource": f"{host}:{port}",
                                    "remediation": "Renew SSL certificate before expiration"
                                })

                    # Check TLS version
                    if protocol in ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1']:
                        findings.append({
                            "title": f"Weak TLS Protocol: {protocol}",
                            "risk_level": "critical" if 'SSL' in protocol else "high",
                            "category": "crypto",
                            "description": f"{protocol} is deprecated and insecure",
                            "affected_resource": f"{host}:{port}",
                            "remediation": "Configure server to use TLS 1.2 or 1.3 only"
                        })
        except Exception as e:
            pass  # Service not available or not using SSL

        return findings

    def scan_open_ports(self, host, ports=[21, 22, 23, 25, 80, 443, 445, 3306, 3389, 5432, 8080]):
        """Scan for common open ports"""
        print(f"  Scanning ports on {host}...")
        findings = []

        insecure_services = {
            21: ("FTP", "critical", "Transmits credentials in plaintext", "Use SFTP or FTPS"),
            23: ("Telnet", "critical", "All data transmitted in plaintext", "Use SSH instead"),
            25: ("SMTP", "medium", "Email server exposed", "Ensure authentication required"),
            80: ("HTTP", "high", "Unencrypted web traffic", "Use HTTPS instead"),
            445: ("SMB", "high", "File sharing exposed (EternalBlue risk)", "Ensure SMBv1 disabled and patched"),
            3306: ("MySQL", "high", "Database exposed to network", "Bind to localhost or use VPN"),
            3389: ("RDP", "medium", "Remote desktop exposed", "Use VPN and strong passwords"),
            5432: ("PostgreSQL", "high", "Database exposed to network", "Bind to localhost or use VPN"),
        }

        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((host, port))
                sock.close()

                if result == 0:  # Port is open
                    if port in insecure_services:
                        name, risk, desc, remedy = insecure_services[port]
                        findings.append({
                            "title": f"Insecure Service: {name} (port {port})",
                            "risk_level": risk,
                            "category": "network",
                            "description": desc,
                            "affected_resource": f"{host}:{port}",
                            "remediation": remedy
                        })
                    elif port == 443:
                        # Check SSL on HTTPS
                        findings.extend(self.scan_ssl_certificate(host, port))
            except:
                pass

        return findings

    def check_os_version(self):
        """Check for outdated OS"""
        print("  Checking OS version...")
        findings = []

        os_name = platform.system()
        os_version = platform.release()

        eol_versions = {
            "Darwin": ["13", "14", "15"],  # macOS High Sierra, Mojave, Catalina
            "Windows": ["7", "8", "8.1"],
            "Linux": []  # Would need distro-specific checks
        }

        if os_name in eol_versions:
            for eol_ver in eol_versions[os_name]:
                if eol_ver in os_version:
                    findings.append({
                        "title": f"End-of-Life Operating System: {os_name} {os_version}",
                        "risk_level": "critical",
                        "category": "host",
                        "description": "OS no longer receives security updates",
                        "affected_resource": "Operating System",
                        "remediation": f"Upgrade to a supported version of {os_name}"
                    })

        return findings

    def check_firewall(self):
        """Check if firewall is enabled"""
        print("  Checking firewall status...")
        findings = []
        os_name = platform.system()

        try:
            if os_name == "Darwin":  # macOS
                result = subprocess.run(['pfctl', '-s', 'info'],
                                      capture_output=True, text=True, timeout=5)
                if 'Disabled' in result.stdout or result.returncode != 0:
                    findings.append({
                        "title": "Firewall Disabled",
                        "risk_level": "medium",
                        "category": "host",
                        "description": "macOS firewall is not active",
                        "affected_resource": "Firewall",
                        "remediation": "Enable firewall in System Preferences"
                    })
            elif os_name == "Linux":
                result = subprocess.run(['ufw', 'status'],
                                      capture_output=True, text=True, timeout=5)
                if 'inactive' in result.stdout.lower():
                    findings.append({
                        "title": "Firewall Disabled",
                        "risk_level": "high",
                        "category": "host",
                        "description": "UFW firewall is inactive",
                        "affected_resource": "Firewall",
                        "remediation": "Enable UFW: sudo ufw enable"
                    })
        except:
            pass  # Command not available or permission denied

        return findings

    def check_system_commands(self):
        """Check for insecure system configurations"""
        print("  Checking system configuration...")
        findings = []

        # Check if nmap is installed (security tool that could be misused)
        try:
            subprocess.run(['which', 'nmap'], capture_output=True, timeout=2)
            # nmap installed - just noting for inventory, not a vulnerability
        except:
            pass

        return findings

    def run_scan(self):
        """Run complete vulnerability scan"""
        print("\n" + "="*60)
        print(f"NetCrypt Standalone Agent")
        print(f"Agent ID: {self.agent_id}")
        print(f"Hostname: {self.hostname}")
        print(f"IP: {self.ip_address}")
        print("="*60)

        scan_started = datetime.utcnow()

        # Run scans
        print("\n[1/4] Scanning SSL/TLS certificates...")
        self.findings.extend(self.scan_ssl_certificate(self.ip_address, 443))
        self.findings.extend(self.scan_ssl_certificate(self.ip_address, 8443))

        print("[2/4] Scanning network ports...")
        self.findings.extend(self.scan_open_ports(self.ip_address))

        print("[3/4] Checking OS version...")
        self.findings.extend(self.check_os_version())

        print("[4/4] Checking system configuration...")
        self.findings.extend(self.check_firewall())
        self.findings.extend(self.check_system_commands())

        scan_completed = datetime.utcnow()

        # Count by risk level
        risk_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for finding in self.findings:
            risk = finding.get("risk_level", "info")
            if risk in risk_counts:
                risk_counts[risk] += 1

        # Create scan result
        scan_result = {
            "agent_id": self.agent_id,
            "agent_hostname": self.hostname,
            "agent_ip": self.ip_address,
            "scan_id": str(uuid.uuid4()),
            "scan_started_at": scan_started.isoformat() + "Z",
            "scan_completed_at": scan_completed.isoformat() + "Z",
            "vulnerabilities": [self._format_finding(f) for f in self.findings],
            "total_vulnerabilities": len(self.findings),
            "critical_count": risk_counts["critical"],
            "high_count": risk_counts["high"],
            "medium_count": risk_counts["medium"],
            "low_count": risk_counts["low"],
            "info_count": risk_counts["info"],
            "scanned_services": [],
            "scanned_ports": [21, 22, 23, 80, 443, 445, 3306, 3389, 5432],
            "os_info": {
                "os": platform.system(),
                "version": platform.release(),
                "architecture": platform.machine()
            }
        }

        # Print summary
        print("\n" + "="*60)
        print("Scan Complete!")
        print("="*60)
        print(f"Total Vulnerabilities: {len(self.findings)}")
        print(f"  Critical: {risk_counts['critical']}")
        print(f"  High:     {risk_counts['high']}")
        print(f"  Medium:   {risk_counts['medium']}")
        print(f"  Low:      {risk_counts['low']}")
        print(f"  Info:     {risk_counts['info']}")
        print("="*60 + "\n")

        # Save local report
        self._save_local_report(scan_result)

        # Submit to admin server
        if ADMIN_URL:
            self._submit_to_admin(scan_result)

        return scan_result

    def _format_finding(self, finding):
        """Format finding for API submission"""
        return {
            "title": finding.get("title", "Unknown"),
            "description": finding.get("description", ""),
            "category": finding.get("category", "host"),
            "type": finding.get("category", "misconfiguration"),
            "risk_level": finding.get("risk_level", "info"),
            "affected_resource": finding.get("affected_resource", "unknown"),
            "port": finding.get("port"),
            "protocol": finding.get("protocol"),
            "cve_ids": finding.get("cve_ids", []),
            "cwe_ids": finding.get("cwe_ids", []),
            "nist_references": [],
            "evidence": {},
            "remediation": finding.get("remediation", "Review and fix"),
            "remediation_complexity": "medium",
            "discovered_at": datetime.utcnow().isoformat() + "Z",
            "scanner_module": "standalone_scanner",
            "confidence": 1.0
        }

    def _save_local_report(self, scan_result):
        """Save scan result to local JSON file"""
        try:
            reports_dir = Path("netcrypt_reports")
            reports_dir.mkdir(exist_ok=True)

            filename = f"scan_{scan_result['scan_id']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            filepath = reports_dir / filename

            with open(filepath, 'w') as f:
                json.dump(scan_result, f, indent=2)

            print(f"✓ Report saved: {filepath}")
        except Exception as e:
            print(f"✗ Failed to save report: {e}")

    def _submit_to_admin(self, scan_result):
        """Submit scan results to admin server"""
        print(f"\nSubmitting results to {ADMIN_URL}...")

        try:
            # First register agent
            agent_data = {
                "agent_id": self.agent_id,
                "hostname": self.hostname,
                "ip_address": self.ip_address,
                "status": "online",
                "last_seen": datetime.utcnow().isoformat() + "Z",
                "current_scan_id": None,
                "total_scans_completed": 0
            }

            # Register agent
            req = urllib.request.Request(
                f"{ADMIN_URL}/api/v1/agents/register",
                data=json.dumps(agent_data).encode('utf-8'),
                headers={
                    'Content-Type': 'application/json',
                    'X-API-Key': API_KEY
                }
            )

            try:
                response = urllib.request.urlopen(req, timeout=30)
                print("✓ Agent registered")
            except urllib.error.HTTPError as e:
                if e.code != 409:  # 409 = already exists, that's ok
                    print(f"✗ Agent registration failed: {e}")
                    return

            # Submit scan results
            req = urllib.request.Request(
                f"{ADMIN_URL}/api/v1/scans/submit",
                data=json.dumps(scan_result).encode('utf-8'),
                headers={
                    'Content-Type': 'application/json',
                    'X-API-Key': API_KEY
                }
            )

            response = urllib.request.urlopen(req, timeout=60)
            print("✓ Results submitted successfully")
            print(f"\nView results at: {ADMIN_URL.replace(':8000', ':3000')}")

        except Exception as e:
            print(f"✗ Failed to submit to admin: {e}")
            print("  Results saved locally in netcrypt_reports/")


def main():
    """Main entry point"""
    print("""
╔══════════════════════════════════════════════════════════╗
║          NetCrypt Standalone Agent v1.0                  ║
║     Lightweight Vulnerability Scanner - No Install       ║
╚══════════════════════════════════════════════════════════╝

WARNING: Only scan networks you own or have permission to test.
Unauthorized scanning is illegal.
    """)

    # Check Python version
    if sys.version_info < (3, 6):
        print("Error: Python 3.6 or higher required")
        sys.exit(1)

    # Check configuration
    if "192.168.1.100" in ADMIN_URL:
        print("⚠️  WARNING: Using default admin URL")
        print(f"   Edit this file and change ADMIN_URL to your server IP\n")

    # Run scan
    agent = StandaloneAgent()
    agent.run_scan()

    print("\nDone! Check netcrypt_reports/ for detailed results.")


if __name__ == "__main__":
    main()
