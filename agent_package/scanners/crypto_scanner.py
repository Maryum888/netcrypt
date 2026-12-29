"""
Cryptographic vulnerability scanner
Scans for weak certificates, algorithms, and cryptographic configurations
"""

import ssl
import socket
import OpenSSL
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
import subprocess
import re


class CryptoScanner:
    """Scanner for cryptographic vulnerabilities"""

    def __init__(self):
        self.results = []

    def scan_ssl_certificate(self, host: str, port: int = 443) -> List[Dict[str, Any]]:
        """
        Scan SSL/TLS certificate for vulnerabilities

        Args:
            host: Hostname or IP address
            port: Port number (default: 443)

        Returns:
            List of vulnerability findings
        """
        findings = []

        try:
            # Create SSL context
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            # Connect and get certificate
            with socket.create_connection((host, port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert_bin = ssock.getpeercert(binary_form=True)
                    protocol_version = ssock.version()

                    # Parse certificate
                    cert = OpenSSL.crypto.load_certificate(
                        OpenSSL.crypto.FILETYPE_ASN1,
                        cert_bin
                    )

                    # Check certificate expiration
                    findings.extend(self._check_certificate_expiry(cert, host, port))

                    # Check signature algorithm
                    findings.extend(self._check_signature_algorithm(cert, host, port))

                    # Check key size
                    findings.extend(self._check_key_size(cert, host, port))

                    # Check TLS version
                    findings.extend(self._check_tls_version(protocol_version, host, port))

                    # Check if self-signed
                    findings.extend(self._check_self_signed(cert, host, port))

        except ssl.SSLError as e:
            findings.append({
                "title": "SSL/TLS Connection Error",
                "description": f"Failed to establish secure connection: {str(e)}",
                "category": "crypto",
                "type": "weak_tls",
                "risk_level": "high",
                "affected_resource": f"{host}:{port}",
                "port": port,
                "protocol": "TLS",
                "evidence": {"error": str(e)},
                "remediation": "Ensure TLS is properly configured with strong cipher suites"
            })
        except socket.timeout:
            findings.append({
                "title": "Connection Timeout",
                "description": f"Connection to {host}:{port} timed out",
                "category": "network",
                "type": "unencrypted_service",
                "risk_level": "info",
                "affected_resource": f"{host}:{port}",
                "port": port,
                "evidence": {},
                "remediation": "Verify service is running and accessible"
            })
        except Exception as e:
            findings.append({
                "title": "Certificate Scan Error",
                "description": f"Error scanning certificate: {str(e)}",
                "category": "crypto",
                "type": "weak_algorithm",
                "risk_level": "info",
                "affected_resource": f"{host}:{port}",
                "port": port,
                "evidence": {"error": str(e)},
                "remediation": "Manual inspection may be required"
            })

        return findings

    def _check_certificate_expiry(self, cert, host: str, port: int) -> List[Dict[str, Any]]:
        """Check if certificate is expired or expiring soon"""
        findings = []

        not_after = datetime.strptime(
            cert.get_notAfter().decode('ascii'),
            '%Y%m%d%H%M%SZ'
        )

        days_until_expiry = (not_after - datetime.utcnow()).days

        if days_until_expiry < 0:
            findings.append({
                "title": "Expired SSL Certificate",
                "description": f"Certificate expired {abs(days_until_expiry)} days ago",
                "category": "crypto",
                "type": "expired_cert",
                "risk_level": "critical",
                "affected_resource": f"{host}:{port}",
                "port": port,
                "protocol": "TLS",
                "cve_ids": [],
                "cwe_ids": ["CWE-295"],
                "evidence": {
                    "expiry_date": not_after.isoformat(),
                    "days_expired": abs(days_until_expiry)
                },
                "remediation": "Renew the SSL certificate immediately"
            })
        elif days_until_expiry < 30:
            findings.append({
                "title": "SSL Certificate Expiring Soon",
                "description": f"Certificate will expire in {days_until_expiry} days",
                "category": "crypto",
                "type": "expired_cert",
                "risk_level": "high" if days_until_expiry < 7 else "medium",
                "affected_resource": f"{host}:{port}",
                "port": port,
                "protocol": "TLS",
                "evidence": {
                    "expiry_date": not_after.isoformat(),
                    "days_until_expiry": days_until_expiry
                },
                "remediation": "Renew the SSL certificate before it expires"
            })

        return findings

    def _check_signature_algorithm(self, cert, host: str, port: int) -> List[Dict[str, Any]]:
        """Check for weak signature algorithms"""
        findings = []

        sig_algorithm = cert.get_signature_algorithm().decode('ascii').lower()

        weak_algorithms = {
            'md5': ('critical', 'MD5 is cryptographically broken'),
            'sha1': ('high', 'SHA-1 is deprecated and vulnerable to collision attacks'),
            'md2': ('critical', 'MD2 is cryptographically broken')
        }

        for weak_algo, (risk_level, description) in weak_algorithms.items():
            if weak_algo in sig_algorithm:
                findings.append({
                    "title": f"Weak Certificate Signature Algorithm: {sig_algorithm}",
                    "description": description,
                    "category": "crypto",
                    "type": "weak_algorithm",
                    "risk_level": risk_level,
                    "affected_resource": f"{host}:{port}",
                    "port": port,
                    "protocol": "TLS",
                    "cve_ids": ["CVE-2005-4900"] if weak_algo == "md5" else [],
                    "cwe_ids": ["CWE-327"],
                    "evidence": {"signature_algorithm": sig_algorithm},
                    "remediation": "Replace certificate with one signed using SHA-256 or stronger"
                })

        return findings

    def _check_key_size(self, cert, host: str, port: int) -> List[Dict[str, Any]]:
        """Check for weak key sizes"""
        findings = []

        pubkey = cert.get_pubkey()
        key_size = pubkey.bits()
        key_type = pubkey.type()

        # RSA key check
        if key_type == OpenSSL.crypto.TYPE_RSA:
            if key_size < 2048:
                findings.append({
                    "title": f"Weak RSA Key Size: {key_size} bits",
                    "description": f"RSA key is only {key_size} bits. Minimum recommended is 2048 bits.",
                    "category": "crypto",
                    "type": "weak_key",
                    "risk_level": "critical" if key_size < 1024 else "high",
                    "affected_resource": f"{host}:{port}",
                    "port": port,
                    "protocol": "TLS",
                    "cwe_ids": ["CWE-326"],
                    "evidence": {
                        "key_type": "RSA",
                        "key_size": key_size,
                        "minimum_recommended": 2048
                    },
                    "remediation": "Generate a new certificate with at least 2048-bit RSA key"
                })
            elif key_size < 3072:
                findings.append({
                    "title": f"Below Recommended RSA Key Size: {key_size} bits",
                    "description": f"RSA key is {key_size} bits. Recommended is 3072 bits or higher.",
                    "category": "crypto",
                    "type": "weak_key",
                    "risk_level": "medium",
                    "affected_resource": f"{host}:{port}",
                    "port": port,
                    "protocol": "TLS",
                    "evidence": {
                        "key_type": "RSA",
                        "key_size": key_size,
                        "recommended": 3072
                    },
                    "remediation": "Consider upgrading to 3072-bit or 4096-bit RSA key"
                })

        return findings

    def _check_tls_version(self, protocol_version: str, host: str, port: int) -> List[Dict[str, Any]]:
        """Check for deprecated TLS versions"""
        findings = []

        weak_versions = {
            'SSLv2': ('critical', 'SSLv2 is completely insecure', ['CVE-2016-0800']),
            'SSLv3': ('critical', 'SSLv3 is vulnerable to POODLE attack', ['CVE-2014-3566']),
            'TLSv1.0': ('high', 'TLSv1.0 is deprecated', []),
            'TLSv1.1': ('high', 'TLSv1.1 is deprecated', []),
        }

        if protocol_version in weak_versions:
            risk_level, description, cves = weak_versions[protocol_version]
            findings.append({
                "title": f"Deprecated TLS Protocol: {protocol_version}",
                "description": description,
                "category": "crypto",
                "type": "weak_tls",
                "risk_level": risk_level,
                "affected_resource": f"{host}:{port}",
                "port": port,
                "protocol": protocol_version,
                "cve_ids": cves,
                "cwe_ids": ["CWE-327"],
                "evidence": {"tls_version": protocol_version},
                "remediation": "Configure server to use TLSv1.2 or TLSv1.3 only"
            })

        return findings

    def _check_self_signed(self, cert, host: str, port: int) -> List[Dict[str, Any]]:
        """Check if certificate is self-signed"""
        findings = []

        issuer = cert.get_issuer()
        subject = cert.get_subject()

        if issuer == subject:
            findings.append({
                "title": "Self-Signed Certificate",
                "description": "Certificate is self-signed and not issued by a trusted CA",
                "category": "crypto",
                "type": "self_signed_cert",
                "risk_level": "medium",
                "affected_resource": f"{host}:{port}",
                "port": port,
                "protocol": "TLS",
                "cwe_ids": ["CWE-295"],
                "evidence": {
                    "issuer": str(issuer),
                    "subject": str(subject)
                },
                "remediation": "Obtain a certificate from a trusted Certificate Authority"
            })

        return findings

    def scan_ssh_config(self, host: str, port: int = 22) -> List[Dict[str, Any]]:
        """
        Scan SSH configuration for weak algorithms

        Args:
            host: Hostname or IP address
            port: SSH port (default: 22)

        Returns:
            List of vulnerability findings
        """
        findings = []

        try:
            # Use ssh-keyscan to get SSH server configuration
            result = subprocess.run(
                ['ssh-keyscan', '-p', str(port), host],
                capture_output=True,
                text=True,
                timeout=5
            )

            if result.returncode == 0:
                output = result.stdout

                # Check for weak key exchange algorithms
                if 'diffie-hellman-group1-sha1' in output.lower():
                    findings.append({
                        "title": "Weak SSH Key Exchange Algorithm",
                        "description": "SSH server supports weak Diffie-Hellman group1-sha1",
                        "category": "crypto",
                        "type": "weak_ssh",
                        "risk_level": "high",
                        "affected_resource": f"{host}:{port}",
                        "port": port,
                        "protocol": "SSH",
                        "cve_ids": ["CVE-2015-4000"],
                        "evidence": {"algorithm": "diffie-hellman-group1-sha1"},
                        "remediation": "Disable weak key exchange algorithms in SSH configuration"
                    })

        except subprocess.TimeoutExpired:
            pass
        except FileNotFoundError:
            # ssh-keyscan not available
            pass
        except Exception:
            pass

        return findings
