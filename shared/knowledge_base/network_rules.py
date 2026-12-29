"""
Knowledge base for network vulnerability rules
"""

from typing import Dict, List, Any


# Unencrypted and insecure services
INSECURE_SERVICES = {
    "critical": {
        21: {"name": "FTP", "description": "Unencrypted file transfer", "secure_alternative": "SFTP (port 22) or FTPS (port 990)"},
        23: {"name": "Telnet", "description": "Unencrypted remote access", "secure_alternative": "SSH (port 22)"},
        69: {"name": "TFTP", "description": "Trivial FTP, no authentication", "secure_alternative": "SFTP or SCP"},
        513: {"name": "rlogin", "description": "Unencrypted remote login", "secure_alternative": "SSH (port 22)"},
        514: {"name": "rsh", "description": "Unencrypted remote shell", "secure_alternative": "SSH (port 22)"},
        6000: {"name": "X11", "description": "Unencrypted X Windows", "secure_alternative": "SSH X11 forwarding"},
    },
    "high": {
        80: {"name": "HTTP", "description": "Unencrypted web traffic", "secure_alternative": "HTTPS (port 443)"},
        143: {"name": "IMAP", "description": "Unencrypted email", "secure_alternative": "IMAPS (port 993)"},
        110: {"name": "POP3", "description": "Unencrypted email", "secure_alternative": "POP3S (port 995)"},
        3306: {"name": "MySQL", "description": "Database exposed externally", "secure_alternative": "Bind to localhost or use VPN"},
        5432: {"name": "PostgreSQL", "description": "Database exposed externally", "secure_alternative": "Bind to localhost or use VPN"},
        27017: {"name": "MongoDB", "description": "Database exposed externally", "secure_alternative": "Bind to localhost or use VPN"},
        6379: {"name": "Redis", "description": "Cache exposed externally", "secure_alternative": "Bind to localhost or use VPN"},
    },
    "medium": {
        161: {"name": "SNMP", "description": "Network management protocol", "secure_alternative": "SNMPv3 with encryption"},
        137: {"name": "NetBIOS", "description": "Legacy Windows networking", "secure_alternative": "Disable if not needed"},
        138: {"name": "NetBIOS", "description": "Legacy Windows networking", "secure_alternative": "Disable if not needed"},
        139: {"name": "SMB", "description": "File sharing without encryption", "secure_alternative": "SMB3 with encryption"},
        445: {"name": "SMB", "description": "File sharing, vulnerable if unpatched", "secure_alternative": "Ensure latest patches applied"},
    }
}

# Commonly exploited ports
HIGH_RISK_PORTS = {
    135: {"name": "MS-RPC", "risk": "Often exploited in Windows", "recommendation": "Firewall if not needed"},
    445: {"name": "SMB", "risk": "EternalBlue and other exploits", "recommendation": "Keep patched, disable SMBv1"},
    3389: {"name": "RDP", "risk": "Frequent brute-force target", "recommendation": "Use VPN, enable NLA, strong passwords"},
    5900: {"name": "VNC", "risk": "Often has weak authentication", "recommendation": "Use SSH tunnel or VPN"},
    8080: {"name": "HTTP-Proxy", "risk": "Often misconfigured", "recommendation": "Ensure authentication required"},
    8443: {"name": "HTTPS-Alt", "risk": "May expose admin panels", "recommendation": "Ensure proper authentication"},
}

# WiFi security standards
WIFI_SECURITY = {
    "critical": ["WEP", "Open", "None"],
    "high": ["WPA", "WPA-PSK"],
    "medium": ["WPA2-PSK"],  # Vulnerable to KRACK
    "acceptable": ["WPA2-Enterprise", "WPA3", "WPA3-Enterprise"]
}

# Common WiFi attack vectors
WIFI_VULNERABILITIES = {
    "WEP": {
        "risk_level": "critical",
        "description": "Easily crackable within minutes",
        "cve": ["CVE-2001-0534"],
        "remediation": "Upgrade to WPA3 or at minimum WPA2-Enterprise"
    },
    "WPA": {
        "risk_level": "high",
        "description": "Vulnerable to TKIP attacks",
        "cve": ["CVE-2008-3826"],
        "remediation": "Upgrade to WPA3 or WPA2 with AES"
    },
    "WPS": {
        "risk_level": "high",
        "description": "PIN can be brute-forced",
        "cve": ["CVE-2011-5053"],
        "remediation": "Disable WPS feature on router"
    },
    "KRACK": {
        "risk_level": "medium",
        "description": "Key Reinstallation Attack on WPA2",
        "cve": ["CVE-2017-13077", "CVE-2017-13078"],
        "remediation": "Update firmware and client devices"
    }
}

# Default/Common ports that should not be publicly exposed
SHOULD_NOT_BE_PUBLIC = {
    22: {"name": "SSH", "recommendation": "Limit to specific IPs or use VPN"},
    3306: {"name": "MySQL", "recommendation": "Bind to localhost only"},
    5432: {"name": "PostgreSQL", "recommendation": "Bind to localhost only"},
    6379: {"name": "Redis", "recommendation": "Bind to localhost only"},
    27017: {"name": "MongoDB", "recommendation": "Bind to localhost only"},
    9200: {"name": "Elasticsearch", "recommendation": "Bind to localhost only"},
    5601: {"name": "Kibana", "recommendation": "Use authentication and reverse proxy"},
}

# Common misconfigurations
COMMON_MISCONFIGS = {
    "no_firewall": {
        "risk_level": "high",
        "description": "No firewall detected or all ports open",
        "remediation": "Enable host-based firewall with default-deny policy"
    },
    "default_credentials": {
        "risk_level": "critical",
        "description": "Service using default username/password",
        "remediation": "Change all default credentials immediately",
        "common_defaults": [
            {"service": "admin panel", "user": "admin", "pass": "admin"},
            {"service": "router", "user": "admin", "pass": "password"},
            {"service": "database", "user": "root", "pass": ""},
        ]
    },
    "unnecessary_services": {
        "risk_level": "medium",
        "description": "Services running that are not required",
        "remediation": "Disable or uninstall unused services"
    },
    "missing_updates": {
        "risk_level": "high",
        "description": "System not receiving security updates",
        "remediation": "Enable automatic security updates"
    }
}

# Network protocols risk assessment
PROTOCOL_RISKS = {
    "HTTP": {
        "risk_level": "high",
        "issues": ["No encryption", "Susceptible to MITM", "Credentials in plaintext"],
        "secure_alternative": "HTTPS"
    },
    "FTP": {
        "risk_level": "critical",
        "issues": ["No encryption", "Credentials in plaintext", "Data tampering"],
        "secure_alternative": "SFTP or FTPS"
    },
    "Telnet": {
        "risk_level": "critical",
        "issues": ["No encryption", "Credentials in plaintext", "Session hijacking"],
        "secure_alternative": "SSH"
    },
    "SNMP v1/v2": {
        "risk_level": "medium",
        "issues": ["Community strings in plaintext", "No authentication"],
        "secure_alternative": "SNMPv3"
    },
}


def check_port_security(port: int, is_public: bool = True) -> Dict[str, Any]:
    """
    Check if a port poses security risks

    Args:
        port: Port number
        is_public: Whether the port is publicly accessible

    Returns:
        Dictionary with risk assessment
    """
    result = {
        "port": port,
        "risk_level": "info",
        "issues": [],
        "recommendations": []
    }

    # Check insecure services
    for risk_level, services in INSECURE_SERVICES.items():
        if port in services:
            service = services[port]
            result["risk_level"] = risk_level
            result["service_name"] = service["name"]
            result["issues"].append(service["description"])
            result["recommendations"].append(service["secure_alternative"])
            return result

    # Check high-risk ports
    if port in HIGH_RISK_PORTS:
        risk_info = HIGH_RISK_PORTS[port]
        result["risk_level"] = "high"
        result["service_name"] = risk_info["name"]
        result["issues"].append(risk_info["risk"])
        result["recommendations"].append(risk_info["recommendation"])
        return result

    # Check ports that shouldn't be public
    if is_public and port in SHOULD_NOT_BE_PUBLIC:
        info = SHOULD_NOT_BE_PUBLIC[port]
        result["risk_level"] = "medium"
        result["service_name"] = info["name"]
        result["issues"].append("Publicly accessible when it should not be")
        result["recommendations"].append(info["recommendation"])
        return result

    return result


def check_wifi_security(security_type: str) -> Dict[str, Any]:
    """
    Check WiFi security configuration

    Args:
        security_type: WiFi security type (WEP, WPA, WPA2, WPA3, etc.)

    Returns:
        Dictionary with risk assessment
    """
    security_upper = security_type.upper()

    for risk_level, types in WIFI_SECURITY.items():
        if any(t.upper() in security_upper for t in types):
            result = {
                "security_type": security_type,
                "risk_level": risk_level,
                "secure": risk_level == "acceptable"
            }

            # Add specific vulnerability info if available
            for vuln_type, vuln_info in WIFI_VULNERABILITIES.items():
                if vuln_type.upper() in security_upper:
                    result.update(vuln_info)
                    break

            return result

    return {
        "security_type": security_type,
        "risk_level": "info",
        "secure": None,
        "message": "Unknown WiFi security type"
    }


def check_protocol_security(protocol: str) -> Dict[str, Any]:
    """
    Check if network protocol is secure

    Args:
        protocol: Protocol name (HTTP, FTP, SSH, etc.)

    Returns:
        Dictionary with risk assessment
    """
    protocol_upper = protocol.upper()

    if protocol_upper in PROTOCOL_RISKS:
        return PROTOCOL_RISKS[protocol_upper]

    return {
        "risk_level": "info",
        "message": f"No specific risks known for {protocol}"
    }
