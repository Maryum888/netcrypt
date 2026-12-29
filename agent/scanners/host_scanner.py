"""
Host vulnerability scanner
Scans for outdated software, misconfigurations, and weak access controls
"""

import platform
import subprocess
import psutil
import re
from typing import List, Dict, Any
from datetime import datetime


class HostScanner:
    """Scanner for host-based vulnerabilities"""

    def __init__(self):
        self.os_name = platform.system()
        self.os_version = platform.version()
        self.os_release = platform.release()

    def get_system_info(self) -> Dict[str, str]:
        """
        Get system information

        Returns:
            Dictionary with OS info
        """
        return {
            "os": self.os_name,
            "version": self.os_version,
            "release": self.os_release,
            "architecture": platform.machine(),
            "hostname": platform.node()
        }

    def check_os_version(self) -> List[Dict[str, Any]]:
        """
        Check if OS version is end-of-life or outdated

        Returns:
            List of vulnerability findings
        """
        findings = []

        # Define EOL dates for various OS versions
        eol_check = {
            "Windows": {
                "7": {"eol": "2020-01-14", "risk": "critical"},
                "8": {"eol": "2016-01-12", "risk": "critical"},
                "8.1": {"eol": "2023-01-10", "risk": "critical"},
                "Server 2008": {"eol": "2020-01-14", "risk": "critical"},
                "Server 2012": {"eol": "2023-10-10", "risk": "critical"},
            },
            "Darwin": {  # macOS
                "10.13": {"eol": "2020-11-12", "risk": "critical"},  # High Sierra
                "10.14": {"eol": "2021-10-25", "risk": "critical"},  # Mojave
                "10.15": {"eol": "2022-09-12", "risk": "high"},  # Catalina
            }
        }

        if self.os_name in eol_check:
            for version_str, info in eol_check[self.os_name].items():
                if version_str in self.os_version or version_str in self.os_release:
                    eol_date = datetime.strptime(info["eol"], "%Y-%m-%d")
                    if datetime.now() > eol_date:
                        findings.append({
                            "title": f"End-of-Life Operating System: {self.os_name} {version_str}",
                            "description": f"This OS version reached end-of-life on {info['eol']} and no longer receives security updates",
                            "category": "host",
                            "type": "outdated_os",
                            "risk_level": info["risk"],
                            "affected_resource": "Operating System",
                            "evidence": {
                                "os": self.os_name,
                                "version": version_str,
                                "eol_date": info["eol"]
                            },
                            "remediation": f"Upgrade to a supported version of {self.os_name}"
                        })

        return findings

    def check_installed_software(self) -> List[Dict[str, Any]]:
        """
        Check for outdated or vulnerable installed software

        Returns:
            List of vulnerability findings
        """
        findings = []

        try:
            if self.os_name == "Darwin":  # macOS
                # Check for outdated Homebrew packages
                result = subprocess.run(
                    ['brew', 'outdated'],
                    capture_output=True,
                    text=True,
                    timeout=30
                )

                if result.returncode == 0 and result.stdout.strip():
                    outdated_packages = result.stdout.strip().split('\n')
                    if len(outdated_packages) > 0:
                        findings.append({
                            "title": f"Outdated Software Packages ({len(outdated_packages)} packages)",
                            "description": f"{len(outdated_packages)} Homebrew packages have available updates",
                            "category": "host",
                            "type": "outdated_software",
                            "risk_level": "medium",
                            "affected_resource": "Homebrew packages",
                            "evidence": {
                                "outdated_count": len(outdated_packages),
                                "packages": outdated_packages[:10]  # First 10
                            },
                            "remediation": "Update packages using: brew upgrade"
                        })

            elif self.os_name == "Linux":
                # Check for available updates (Debian/Ubuntu)
                try:
                    result = subprocess.run(
                        ['apt', 'list', '--upgradable'],
                        capture_output=True,
                        text=True,
                        timeout=30
                    )
                    if result.returncode == 0:
                        upgradable_lines = [line for line in result.stdout.split('\n') if 'upgradable' in line.lower()]
                        if len(upgradable_lines) > 0:
                            findings.append({
                                "title": f"Outdated Software Packages ({len(upgradable_lines)} packages)",
                                "description": f"{len(upgradable_lines)} packages have available updates",
                                "category": "host",
                                "type": "outdated_software",
                                "risk_level": "medium",
                                "affected_resource": "APT packages",
                                "evidence": {
                                    "outdated_count": len(upgradable_lines)
                                },
                                "remediation": "Update packages using: sudo apt update && sudo apt upgrade"
                            })
                except FileNotFoundError:
                    # Try yum/dnf for Red Hat based
                    try:
                        result = subprocess.run(
                            ['yum', 'check-update'],
                            capture_output=True,
                            text=True,
                            timeout=30
                        )
                        if result.returncode == 100:  # Exit code 100 means updates available
                            findings.append({
                                "title": "Outdated Software Packages",
                                "description": "System packages have available updates",
                                "category": "host",
                                "type": "outdated_software",
                                "risk_level": "medium",
                                "affected_resource": "YUM packages",
                                "evidence": {},
                                "remediation": "Update packages using: sudo yum update"
                            })
                    except FileNotFoundError:
                        pass

            elif self.os_name == "Windows":
                # Check Windows Update status (requires admin)
                pass  # Windows Update check is complex

        except Exception:
            pass  # Software check is best-effort

        return findings

    def check_running_services(self) -> List[Dict[str, Any]]:
        """
        Check for suspicious or unnecessary running services

        Returns:
            List of vulnerability findings
        """
        findings = []

        # List of services that might be risky if running
        risky_services = {
            "telnetd": {"risk": "critical", "description": "Telnet daemon running"},
            "ftpd": {"risk": "high", "description": "FTP daemon running"},
            "rshd": {"risk": "critical", "description": "Remote shell daemon running"},
            "rlogind": {"risk": "critical", "description": "Remote login daemon running"},
        }

        try:
            # Get running processes
            for proc in psutil.process_iter(['name', 'username']):
                try:
                    proc_name = proc.info['name'].lower()

                    for service_name, info in risky_services.items():
                        if service_name in proc_name:
                            findings.append({
                                "title": f"Insecure Service Running: {proc.info['name']}",
                                "description": info['description'],
                                "category": "host",
                                "type": "misconfiguration",
                                "risk_level": info['risk'],
                                "affected_resource": proc.info['name'],
                                "evidence": {
                                    "process": proc.info['name'],
                                    "user": proc.info.get('username', 'unknown')
                                },
                                "remediation": "Stop and disable this insecure service"
                            })

                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue

        except Exception:
            pass  # Service check is best-effort

        return findings

    def check_system_configuration(self) -> List[Dict[str, Any]]:
        """
        Check for system misconfigurations

        Returns:
            List of vulnerability findings
        """
        findings = []

        try:
            if self.os_name == "Windows":
                # Check if SMBv1 is enabled
                result = subprocess.run(
                    ['powershell', '-Command', 'Get-WindowsOptionalFeature', '-Online', '-FeatureName', 'SMB1Protocol'],
                    capture_output=True,
                    text=True,
                    timeout=10
                )
                if 'Enabled' in result.stdout:
                    findings.append({
                        "title": "SMBv1 Enabled (EternalBlue Vulnerability)",
                        "description": "SMBv1 protocol is enabled, making the system vulnerable to EternalBlue and other attacks",
                        "category": "host",
                        "type": "misconfiguration",
                        "risk_level": "critical",
                        "affected_resource": "SMB Protocol",
                        "cve_ids": ["CVE-2017-0144"],
                        "evidence": {"smbv1_status": "enabled"},
                        "remediation": "Disable SMBv1: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol"
                    })

                # Check Windows Defender status
                result = subprocess.run(
                    ['powershell', '-Command', 'Get-MpComputerStatus'],
                    capture_output=True,
                    text=True,
                    timeout=10
                )
                if 'RealTimeProtectionEnabled' in result.stdout:
                    if 'False' in result.stdout:
                        findings.append({
                            "title": "Windows Defender Real-Time Protection Disabled",
                            "description": "Windows Defender real-time protection is turned off",
                            "category": "host",
                            "type": "misconfiguration",
                            "risk_level": "high",
                            "affected_resource": "Windows Defender",
                            "evidence": {"realtime_protection": "disabled"},
                            "remediation": "Enable Windows Defender real-time protection"
                        })

            elif self.os_name == "Linux":
                # Check if SELinux is disabled (if applicable)
                try:
                    result = subprocess.run(
                        ['getenforce'],
                        capture_output=True,
                        text=True,
                        timeout=5
                    )
                    if result.returncode == 0:
                        status = result.stdout.strip()
                        if status.lower() in ['disabled', 'permissive']:
                            findings.append({
                                "title": f"SELinux {status}",
                                "description": "SELinux is not in enforcing mode, reducing system security",
                                "category": "host",
                                "type": "misconfiguration",
                                "risk_level": "medium",
                                "affected_resource": "SELinux",
                                "evidence": {"selinux_status": status.lower()},
                                "remediation": "Enable SELinux in enforcing mode"
                            })
                except FileNotFoundError:
                    pass  # SELinux not installed

                # Check SSH configuration
                try:
                    with open('/etc/ssh/sshd_config', 'r') as f:
                        ssh_config = f.read()

                    if re.search(r'^\s*PermitRootLogin\s+yes', ssh_config, re.MULTILINE):
                        findings.append({
                            "title": "SSH Root Login Permitted",
                            "description": "SSH is configured to allow direct root login",
                            "category": "host",
                            "type": "weak_access_control",
                            "risk_level": "high",
                            "affected_resource": "/etc/ssh/sshd_config",
                            "evidence": {"permit_root_login": "yes"},
                            "remediation": "Set 'PermitRootLogin no' in /etc/ssh/sshd_config"
                        })

                    if re.search(r'^\s*PasswordAuthentication\s+yes', ssh_config, re.MULTILINE):
                        findings.append({
                            "title": "SSH Password Authentication Enabled",
                            "description": "SSH allows password authentication, susceptible to brute-force",
                            "category": "host",
                            "type": "weak_access_control",
                            "risk_level": "medium",
                            "affected_resource": "/etc/ssh/sshd_config",
                            "evidence": {"password_authentication": "yes"},
                            "remediation": "Use key-based authentication and set 'PasswordAuthentication no'"
                        })

                except (FileNotFoundError, PermissionError):
                    pass  # SSH config not accessible

            elif self.os_name == "Darwin":  # macOS
                # Check if FileVault is enabled
                result = subprocess.run(
                    ['fdesetup', 'status'],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                if 'FileVault is Off' in result.stdout:
                    findings.append({
                        "title": "FileVault Disk Encryption Disabled",
                        "description": "Full disk encryption is not enabled",
                        "category": "host",
                        "type": "misconfiguration",
                        "risk_level": "medium",
                        "affected_resource": "FileVault",
                        "evidence": {"filevault_status": "off"},
                        "remediation": "Enable FileVault in System Preferences > Security & Privacy"
                    })

        except Exception:
            pass  # Configuration check is best-effort

        return findings

    def check_password_policy(self) -> List[Dict[str, Any]]:
        """
        Check password policy settings

        Returns:
            List of vulnerability findings
        """
        findings = []

        # This is platform-specific and often requires admin privileges
        # Placeholder for password policy checks

        return findings

    def scan_all(self) -> List[Dict[str, Any]]:
        """
        Run all host scans

        Returns:
            Combined list of all findings
        """
        all_findings = []

        all_findings.extend(self.check_os_version())
        all_findings.extend(self.check_installed_software())
        all_findings.extend(self.check_running_services())
        all_findings.extend(self.check_system_configuration())
        all_findings.extend(self.check_password_policy())

        return all_findings
