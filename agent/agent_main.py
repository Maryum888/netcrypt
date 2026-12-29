"""
Main agent application
Orchestrates scanning, analysis, storage, and reporting
"""

import sys
import os
import uuid
import socket
import platform
from datetime import datetime
from typing import Dict, Any, List
import argparse

# Add paths
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanners.crypto_scanner import CryptoScanner
from scanners.network_scanner import NetworkScanner
from scanners.host_scanner import HostScanner
from analyzer.vulnerability_analyzer import VulnerabilityAnalyzer
from db.local_db import LocalDatabase
from reports.report_generator import ReportGenerator
from utils.admin_client import AdminClient
from shared.schemas.vulnerability import ScanResult, Vulnerability, AgentStatus


class VulnerabilityAgent:
    """Main vulnerability scanning agent"""

    def __init__(self, config: Dict[str, Any]):
        """
        Initialize agent

        Args:
            config: Agent configuration
        """
        self.config = config
        self.agent_id = config.get('agent_id') or str(uuid.uuid4())
        self.hostname = socket.gethostname()
        self.ip_address = self._get_local_ip()

        # Initialize components
        self.crypto_scanner = CryptoScanner()
        self.network_scanner = NetworkScanner()
        self.host_scanner = HostScanner()
        self.analyzer = VulnerabilityAnalyzer()
        self.local_db = LocalDatabase(config.get('db_path', './agent_data.db'))
        self.report_generator = ReportGenerator(config.get('reports_dir', './reports'))

        # Initialize admin client if configured
        self.admin_client = None
        if config.get('admin_url') and config.get('api_key'):
            self.admin_client = AdminClient(
                config['admin_url'],
                config['api_key']
            )

        print(f"Agent initialized: {self.agent_id}")
        print(f"Hostname: {self.hostname}")
        print(f"IP Address: {self.ip_address}")

    def _get_local_ip(self) -> str:
        """Get local IP address"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except:
            return "127.0.0.1"

    def register_with_admin(self) -> bool:
        """
        Register agent with admin server

        Returns:
            True if successful
        """
        if not self.admin_client:
            print("Admin client not configured")
            return False

        print("Registering agent with admin server...")

        agent_status = {
            "agent_id": self.agent_id,
            "hostname": self.hostname,
            "ip_address": self.ip_address,
            "status": "online",
            "last_seen": datetime.utcnow().isoformat(),
            "current_scan_id": None,
            "total_scans_completed": 0
        }

        success = self.admin_client.register_agent(agent_status)

        if success:
            print("✓ Agent registered successfully")
        else:
            print("✗ Agent registration failed")

        return success

    def run_scan(self, scan_config: Dict[str, Any] = None) -> str:
        """
        Run complete vulnerability scan

        Args:
            scan_config: Scan configuration options

        Returns:
            Scan ID
        """
        scan_config = scan_config or {}
        scan_id = str(uuid.uuid4())
        scan_started_at = datetime.utcnow()

        print(f"\n{'='*60}")
        print(f"Starting vulnerability scan: {scan_id}")
        print(f"Time: {scan_started_at.strftime('%Y-%m-%d %H:%M:%S UTC')}")
        print(f"{'='*60}\n")

        all_findings = []
        scanned_services = []
        scanned_ports = []

        # Run crypto scans
        if scan_config.get('scan_crypto', True):
            print("[1/4] Running cryptographic vulnerability scan...")
            try:
                # Scan local SSL services
                local_ip = self.ip_address

                # Common SSL/TLS ports to check
                ssl_ports = [443, 8443, 993, 995, 990]
                for port in ssl_ports:
                    findings = self.crypto_scanner.scan_ssl_certificate(local_ip, port)
                    if findings:
                        all_findings.extend(findings)
                        scanned_services.append(f"TLS:{port}")
                        scanned_ports.append(port)

                # Scan SSH
                ssh_findings = self.crypto_scanner.scan_ssh_config(local_ip, 22)
                if ssh_findings:
                    all_findings.extend(ssh_findings)
                    scanned_services.append("SSH:22")
                    scanned_ports.append(22)

                print(f"   Found {len([f for f in all_findings if f['category'] == 'crypto'])} crypto issues")

            except Exception as e:
                print(f"   Error during crypto scan: {e}")

        # Run network scans
        if scan_config.get('scan_network', True):
            print("[2/4] Running network vulnerability scan...")
            try:
                # Port scan
                port_findings = self.network_scanner.scan_ports(
                    self.ip_address,
                    scan_config.get('port_range', '1-1000')
                )
                all_findings.extend(port_findings)

                # Firewall check
                firewall_findings = self.network_scanner.check_firewall_status()
                all_findings.extend(firewall_findings)

                # WiFi check
                wifi_findings = self.network_scanner.scan_wifi_security()
                all_findings.extend(wifi_findings)

                network_count = len([f for f in all_findings if f['category'] == 'network'])
                print(f"   Found {network_count} network issues")

            except Exception as e:
                print(f"   Error during network scan: {e}")

        # Run host scans
        if scan_config.get('scan_host', True):
            print("[3/4] Running host vulnerability scan...")
            try:
                host_findings = self.host_scanner.scan_all()
                all_findings.extend(host_findings)

                host_count = len([f for f in all_findings if f['category'] == 'host'])
                print(f"   Found {host_count} host issues")

            except Exception as e:
                print(f"   Error during host scan: {e}")

        # Analyze and enrich findings
        print("[4/4] Analyzing findings with knowledge base...")
        try:
            enriched_findings = self.analyzer.analyze_and_enrich(all_findings)
            risk_counts = self.analyzer.calculate_risk_score(enriched_findings)

            print(f"   Analysis complete:")
            print(f"      Critical: {risk_counts['critical']}")
            print(f"      High:     {risk_counts['high']}")
            print(f"      Medium:   {risk_counts['medium']}")
            print(f"      Low:      {risk_counts['low']}")
            print(f"      Info:     {risk_counts['info']}")

        except Exception as e:
            print(f"   Error during analysis: {e}")
            enriched_findings = all_findings
            risk_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}

        scan_completed_at = datetime.utcnow()

        # Create scan result
        scan_result = {
            'scan_id': scan_id,
            'agent_id': self.agent_id,
            'agent_hostname': self.hostname,
            'agent_ip': self.ip_address,
            'scan_started_at': scan_started_at,
            'scan_completed_at': scan_completed_at,
            'vulnerabilities': enriched_findings,
            'total_vulnerabilities': len(enriched_findings),
            'critical_count': risk_counts['critical'],
            'high_count': risk_counts['high'],
            'medium_count': risk_counts['medium'],
            'low_count': risk_counts['low'],
            'info_count': risk_counts['info'],
            'scanned_services': scanned_services,
            'scanned_ports': scanned_ports,
            'os_info': self.host_scanner.get_system_info()
        }

        # Save to local database
        print("\nSaving results to local database...")
        self.local_db.save_scan_result(scan_result)

        # Generate reports
        print("Generating reports...")
        json_report = self.report_generator.generate_json_report(scan_result)
        print(f"   JSON report: {json_report}")

        pdf_report = self.report_generator.generate_pdf_report(scan_result)
        print(f"   PDF report:  {pdf_report}")

        # Submit to admin server
        if self.admin_client and scan_config.get('submit_to_admin', True):
            print("\nSubmitting results to admin server...")
            success = self.admin_client.submit_scan_result(scan_result)
            if success:
                self.local_db.mark_scan_submitted(scan_id)
                print("✓ Results submitted successfully")
            else:
                print("✗ Failed to submit results")

        duration = (scan_completed_at - scan_started_at).total_seconds()
        print(f"\n{'='*60}")
        print(f"Scan completed in {duration:.2f} seconds")
        print(f"Total vulnerabilities found: {len(enriched_findings)}")
        print(f"Scan ID: {scan_id}")
        print(f"{'='*60}\n")

        return scan_id

    def get_statistics(self) -> Dict[str, Any]:
        """Get agent statistics"""
        return self.local_db.get_statistics()


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(description='NetCrypt Vulnerability Scanner Agent')
    parser.add_argument('--admin-url', help='Admin server URL', default='http://localhost:8000')
    parser.add_argument('--api-key', help='API key for admin server', default='agent-api-key-change-this-in-production')
    parser.add_argument('--no-submit', action='store_true', help='Do not submit results to admin')
    parser.add_argument('--crypto-only', action='store_true', help='Only run crypto scans')
    parser.add_argument('--network-only', action='store_true', help='Only run network scans')
    parser.add_argument('--host-only', action='store_true', help='Only run host scans')
    parser.add_argument('--port-range', help='Port range to scan', default='1-1000')

    args = parser.parse_args()

    # Configuration
    config = {
        'agent_id': None,  # Will be auto-generated
        'admin_url': args.admin_url,
        'api_key': args.api_key,
        'db_path': './agent_data.db',
        'reports_dir': './reports'
    }

    # Create agent
    agent = VulnerabilityAgent(config)

    # Register with admin (if not disabled)
    if not args.no_submit:
        agent.register_with_admin()

    # Scan configuration
    scan_config = {
        'scan_crypto': not (args.network_only or args.host_only),
        'scan_network': not (args.crypto_only or args.host_only),
        'scan_host': not (args.crypto_only or args.network_only),
        'submit_to_admin': not args.no_submit,
        'port_range': args.port_range
    }

    # Run scan
    scan_id = agent.run_scan(scan_config)

    # Show statistics
    stats = agent.get_statistics()
    print("\nAgent Statistics:")
    print(f"  Total scans: {stats.get('total_scans', 0)}")
    print(f"  Total vulnerabilities: {stats.get('total_vulnerabilities', 0)}")
    print(f"  Pending submission: {stats.get('pending_submission', 0)}")


if __name__ == "__main__":
    main()
