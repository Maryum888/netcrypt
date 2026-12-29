"""
Knowledge base for host vulnerability rules
"""

from typing import Dict, List, Any
from datetime import datetime, timedelta


# Operating system end-of-life dates and support status
OS_EOL_DATES = {
    "Windows": {
        "Windows 7": {"eol": "2020-01-14", "risk_level": "critical"},
        "Windows 8": {"eol": "2016-01-12", "risk_level": "critical"},
        "Windows 8.1": {"eol": "2023-01-10", "risk_level": "critical"},
        "Windows 10": {"eol": "2025-10-14", "risk_level": "medium"},  # Some versions already EOL
        "Windows Server 2008": {"eol": "2020-01-14", "risk_level": "critical"},
        "Windows Server 2012": {"eol": "2023-10-10", "risk_level": "critical"},
    },
    "Linux": {
        "Ubuntu 16.04": {"eol": "2021-04-30", "risk_level": "critical"},
        "Ubuntu 18.04": {"eol": "2023-04-30", "risk_level": "high"},
        "Debian 9": {"eol": "2022-06-30", "risk_level": "critical"},
        "CentOS 7": {"eol": "2024-06-30", "risk_level": "high"},
        "CentOS 8": {"eol": "2021-12-31", "risk_level": "critical"},
    },
    "macOS": {
        "10.13 High Sierra": {"eol": "2020-11-12", "risk_level": "critical"},
        "10.14 Mojave": {"eol": "2021-10-25", "risk_level": "critical"},
        "10.15 Catalina": {"eol": "2022-09-12", "risk_level": "high"},
    }
}

# Critical software that should be kept updated
CRITICAL_SOFTWARE = {
    "browsers": {
        "Chrome": {"update_frequency_days": 30, "risk_if_outdated": "high"},
        "Firefox": {"update_frequency_days": 30, "risk_if_outdated": "high"},
        "Edge": {"update_frequency_days": 30, "risk_if_outdated": "high"},
        "Safari": {"update_frequency_days": 30, "risk_if_outdated": "high"},
    },
    "runtime": {
        "Java": {"update_frequency_days": 90, "risk_if_outdated": "critical"},
        "Python": {"update_frequency_days": 90, "risk_if_outdated": "medium"},
        "Node.js": {"update_frequency_days": 90, "risk_if_outdated": "medium"},
        ".NET Framework": {"update_frequency_days": 90, "risk_if_outdated": "high"},
    },
    "security": {
        "OpenSSL": {"update_frequency_days": 30, "risk_if_outdated": "critical"},
        "OpenSSH": {"update_frequency_days": 60, "risk_if_outdated": "high"},
    },
    "servers": {
        "Apache": {"update_frequency_days": 60, "risk_if_outdated": "high"},
        "Nginx": {"update_frequency_days": 60, "risk_if_outdated": "high"},
        "IIS": {"update_frequency_days": 60, "risk_if_outdated": "high"},
    }
}

# Common misconfigurations by OS
OS_MISCONFIGURATIONS = {
    "Windows": {
        "smb_v1_enabled": {
            "risk_level": "critical",
            "description": "SMBv1 is enabled (EternalBlue vulnerability)",
            "cve": ["CVE-2017-0144"],
            "remediation": "Disable SMBv1: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol"
        },
        "rdp_nla_disabled": {
            "risk_level": "high",
            "description": "RDP Network Level Authentication disabled",
            "remediation": "Enable NLA in Remote Desktop settings"
        },
        "uac_disabled": {
            "risk_level": "medium",
            "description": "User Account Control (UAC) is disabled",
            "remediation": "Enable UAC for better privilege separation"
        },
        "defender_disabled": {
            "risk_level": "high",
            "description": "Windows Defender is disabled",
            "remediation": "Enable Windows Defender or install alternative AV"
        },
        "auto_update_disabled": {
            "risk_level": "high",
            "description": "Automatic updates are disabled",
            "remediation": "Enable automatic Windows updates"
        }
    },
    "Linux": {
        "root_ssh_enabled": {
            "risk_level": "high",
            "description": "SSH root login is permitted",
            "remediation": "Set PermitRootLogin no in /etc/ssh/sshd_config"
        },
        "password_ssh_enabled": {
            "risk_level": "medium",
            "description": "SSH password authentication enabled",
            "remediation": "Use key-based authentication only"
        },
        "firewall_disabled": {
            "risk_level": "high",
            "description": "Firewall (iptables/ufw) is not active",
            "remediation": "Enable and configure firewall"
        },
        "selinux_disabled": {
            "risk_level": "medium",
            "description": "SELinux is disabled or in permissive mode",
            "remediation": "Enable SELinux in enforcing mode"
        },
        "unattended_upgrades_disabled": {
            "risk_level": "medium",
            "description": "Automatic security updates not configured",
            "remediation": "Enable unattended-upgrades package"
        }
    },
    "macOS": {
        "firewall_disabled": {
            "risk_level": "medium",
            "description": "macOS firewall is disabled",
            "remediation": "Enable firewall in System Preferences > Security"
        },
        "filevault_disabled": {
            "risk_level": "medium",
            "description": "FileVault disk encryption is disabled",
            "remediation": "Enable FileVault for full disk encryption"
        },
        "gatekeeper_disabled": {
            "risk_level": "high",
            "description": "Gatekeeper is disabled",
            "remediation": "Enable Gatekeeper to prevent malware"
        }
    }
}

# Weak access control patterns
WEAK_ACCESS_CONTROLS = {
    "password_policies": {
        "no_complexity": {
            "risk_level": "high",
            "description": "No password complexity requirements",
            "remediation": "Require passwords with mixed case, numbers, and symbols"
        },
        "short_passwords": {
            "risk_level": "high",
            "description": "Passwords shorter than 12 characters allowed",
            "remediation": "Enforce minimum password length of 12 characters"
        },
        "no_expiry": {
            "risk_level": "low",
            "description": "Passwords never expire (note: modern guidance varies)",
            "remediation": "Consider risk-based password rotation policy"
        },
        "no_lockout": {
            "risk_level": "medium",
            "description": "No account lockout after failed attempts",
            "remediation": "Implement account lockout after 5-10 failed attempts"
        }
    },
    "file_permissions": {
        "world_writable": {
            "risk_level": "high",
            "description": "Sensitive files with world-writable permissions",
            "remediation": "Restrict file permissions using chmod"
        },
        "suid_binaries": {
            "risk_level": "medium",
            "description": "Unnecessary SUID/SGID binaries",
            "remediation": "Remove SUID bit from non-essential binaries"
        }
    },
    "authentication": {
        "no_mfa": {
            "risk_level": "high",
            "description": "Multi-factor authentication not enabled",
            "remediation": "Enable MFA for all user accounts"
        },
        "shared_accounts": {
            "risk_level": "medium",
            "description": "Multiple users sharing accounts",
            "remediation": "Create individual accounts for each user"
        }
    }
}

# Unauthorized or risky software
RISKY_SOFTWARE = {
    "remote_access": [
        {"name": "TeamViewer", "risk": "Unmanaged remote access", "risk_level": "medium"},
        {"name": "AnyDesk", "risk": "Unmanaged remote access", "risk_level": "medium"},
        {"name": "LogMeIn", "risk": "Unmanaged remote access", "risk_level": "medium"},
    ],
    "file_sharing": [
        {"name": "BitTorrent", "risk": "P2P file sharing, potential malware", "risk_level": "medium"},
        {"name": "uTorrent", "risk": "P2P file sharing, potential malware", "risk_level": "medium"},
    ],
    "deprecated_crypto_tools": [
        {"name": "PGP 2.x", "risk": "Uses outdated crypto (MD5, IDEA)", "risk_level": "high"},
        {"name": "TrueCrypt", "risk": "No longer maintained, potential vulnerabilities", "risk_level": "medium"},
    ]
}

# Patch management thresholds
PATCH_THRESHOLDS = {
    "critical_patches": {
        "max_age_days": 7,
        "risk_if_exceeded": "critical",
        "description": "Critical security patches should be applied within 7 days"
    },
    "high_patches": {
        "max_age_days": 30,
        "risk_if_exceeded": "high",
        "description": "High severity patches should be applied within 30 days"
    },
    "medium_patches": {
        "max_age_days": 90,
        "risk_if_exceeded": "medium",
        "description": "Medium severity patches should be applied within 90 days"
    }
}


def check_os_support(os_name: str, os_version: str) -> Dict[str, Any]:
    """
    Check if OS version is still supported

    Args:
        os_name: Operating system name (Windows, Linux, macOS)
        os_version: OS version string

    Returns:
        Dictionary with support status and risk assessment
    """
    if os_name not in OS_EOL_DATES:
        return {
            "risk_level": "info",
            "supported": None,
            "message": f"No EOL data for {os_name}"
        }

    for version, info in OS_EOL_DATES[os_name].items():
        if version.lower() in os_version.lower():
            eol_date = datetime.strptime(info["eol"], "%Y-%m-%d")
            is_eol = datetime.now() > eol_date

            return {
                "os_name": os_name,
                "os_version": version,
                "eol_date": info["eol"],
                "is_eol": is_eol,
                "risk_level": info["risk_level"] if is_eol else "info",
                "supported": not is_eol,
                "message": f"{version} reached end-of-life on {info['eol']}" if is_eol else f"{version} is still supported"
            }

    return {
        "risk_level": "info",
        "message": f"Version {os_version} not in EOL database"
    }


def check_software_age(software_name: str, last_update_date: datetime, category: str = None) -> Dict[str, Any]:
    """
    Check if software is outdated based on update frequency

    Args:
        software_name: Name of the software
        last_update_date: When it was last updated
        category: Software category (browsers, runtime, security, servers)

    Returns:
        Dictionary with risk assessment
    """
    days_since_update = (datetime.now() - last_update_date).days

    # Search for the software in critical software list
    for cat, software_list in CRITICAL_SOFTWARE.items():
        if category and cat != category:
            continue

        for software, info in software_list.items():
            if software.lower() in software_name.lower():
                threshold = info["update_frequency_days"]
                if days_since_update > threshold:
                    return {
                        "software": software_name,
                        "days_since_update": days_since_update,
                        "threshold": threshold,
                        "risk_level": info["risk_if_outdated"],
                        "outdated": True,
                        "message": f"{software_name} hasn't been updated in {days_since_update} days (threshold: {threshold} days)"
                    }

    return {
        "software": software_name,
        "days_since_update": days_since_update,
        "risk_level": "info",
        "outdated": False
    }


def check_patch_age(patch_severity: str, patch_released_date: datetime) -> Dict[str, Any]:
    """
    Check if a patch should have been applied by now

    Args:
        patch_severity: Severity level (critical, high, medium, low)
        patch_released_date: When the patch was released

    Returns:
        Dictionary with risk assessment
    """
    severity_key = f"{patch_severity.lower()}_patches"

    if severity_key not in PATCH_THRESHOLDS:
        return {
            "risk_level": "info",
            "message": f"Unknown patch severity: {patch_severity}"
        }

    threshold_info = PATCH_THRESHOLDS[severity_key]
    days_since_release = (datetime.now() - patch_released_date).days

    if days_since_release > threshold_info["max_age_days"]:
        return {
            "patch_severity": patch_severity,
            "days_since_release": days_since_release,
            "threshold": threshold_info["max_age_days"],
            "risk_level": threshold_info["risk_if_exceeded"],
            "overdue": True,
            "message": f"{patch_severity.capitalize()} patch is {days_since_release} days old (should be applied within {threshold_info['max_age_days']} days)"
        }

    return {
        "patch_severity": patch_severity,
        "days_since_release": days_since_release,
        "risk_level": "info",
        "overdue": False,
        "message": "Patch applied within acceptable timeframe"
    }
