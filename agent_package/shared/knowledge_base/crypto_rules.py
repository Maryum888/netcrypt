"""
Knowledge base for cryptographic vulnerability rules
"""

from typing import Dict, List, Any


# Weak cryptographic algorithms
WEAK_ALGORITHMS = {
    "symmetric": {
        "critical": ["DES", "3DES", "RC4", "RC2"],
        "high": ["AES-128-ECB"],
        "medium": ["AES-128-CBC"],
    },
    "asymmetric": {
        "critical": ["RSA-512", "RSA-1024"],
        "high": ["RSA-2048"],
        "medium": ["DSA"],
    },
    "hash": {
        "critical": ["MD2", "MD4", "MD5"],
        "high": ["SHA1"],
        "medium": ["SHA-224"],
    }
}

# Minimum key sizes (in bits)
MINIMUM_KEY_SIZES = {
    "RSA": {
        "acceptable": 3072,
        "minimum": 2048,
        "weak": 1024
    },
    "ECC": {
        "acceptable": 384,
        "minimum": 256,
        "weak": 160
    },
    "AES": {
        "acceptable": 256,
        "minimum": 128,
        "weak": 64
    }
}

# TLS/SSL protocol versions
TLS_VERSIONS = {
    "critical": ["SSLv2", "SSLv3"],
    "high": ["TLSv1.0", "TLSv1.1"],
    "acceptable": ["TLSv1.2", "TLSv1.3"]
}

# Weak TLS cipher suites
WEAK_CIPHER_SUITES = {
    "critical": [
        "NULL",
        "EXPORT",
        "DES",
        "RC4",
        "MD5",
        "anon",
        "aNULL",
        "eNULL"
    ],
    "high": [
        "3DES",
        "CBC3",
        "IDEA"
    ],
    "medium": [
        "AES128-SHA",
        "AES256-SHA"
    ]
}

# SSH vulnerabilities
SSH_WEAK_CONFIG = {
    "key_exchange": {
        "critical": ["diffie-hellman-group1-sha1"],
        "high": ["diffie-hellman-group14-sha1"],
        "acceptable": ["diffie-hellman-group14-sha256", "ecdh-sha2-nistp256"]
    },
    "encryption": {
        "critical": ["3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc"],
        "high": ["arcfour", "arcfour128", "arcfour256"],
        "acceptable": ["aes128-gcm@openssh.com", "chacha20-poly1305@openssh.com"]
    },
    "mac": {
        "critical": ["hmac-md5", "hmac-md5-96"],
        "high": ["hmac-sha1", "hmac-sha1-96"],
        "acceptable": ["hmac-sha2-256", "hmac-sha2-512"]
    }
}

# Certificate validation rules
CERT_VALIDATION_RULES = {
    "expiry_warning_days": 30,  # Warn if cert expires within 30 days
    "minimum_validity_days": 90,
    "required_key_usage": ["digitalSignature", "keyEncipherment"],
    "forbidden_cn_wildcards": ["*.*", "*"],  # Dangerous wildcard patterns
    "minimum_signature_algorithm": "sha256",
    "weak_signature_algorithms": ["md5", "sha1"]
}

# Post-Quantum Cryptography (PQC) recommendations
PQC_ALGORITHMS = {
    "signature": [
        "CRYSTALS-Dilithium",
        "FALCON",
        "SPHINCS+"
    ],
    "kem": [  # Key Encapsulation Mechanisms
        "CRYSTALS-Kyber",
        "NTRU",
        "SABER"
    ]
}


def get_algorithm_risk(algorithm: str, category: str) -> str:
    """
    Determine risk level for a cryptographic algorithm

    Args:
        algorithm: Algorithm name (e.g., "MD5", "RSA-1024")
        category: Category (symmetric, asymmetric, hash)

    Returns:
        Risk level: critical, high, medium, low, or acceptable
    """
    algorithm_upper = algorithm.upper()

    if category in WEAK_ALGORITHMS:
        for risk_level, algorithms in WEAK_ALGORITHMS[category].items():
            if any(weak_algo.upper() in algorithm_upper for weak_algo in algorithms):
                return risk_level

    return "acceptable"


def get_key_size_risk(key_type: str, key_size: int) -> Dict[str, Any]:
    """
    Determine risk level based on key size

    Args:
        key_type: Type of key (RSA, ECC, AES)
        key_size: Size in bits

    Returns:
        Dictionary with risk_level and recommendation
    """
    if key_type not in MINIMUM_KEY_SIZES:
        return {"risk_level": "info", "recommendation": "Unknown key type"}

    sizes = MINIMUM_KEY_SIZES[key_type]

    if key_size < sizes["weak"]:
        return {
            "risk_level": "critical",
            "recommendation": f"Extremely weak {key_type} key. Minimum should be {sizes['acceptable']} bits."
        }
    elif key_size < sizes["minimum"]:
        return {
            "risk_level": "high",
            "recommendation": f"Weak {key_type} key. Should be at least {sizes['minimum']} bits."
        }
    elif key_size < sizes["acceptable"]:
        return {
            "risk_level": "medium",
            "recommendation": f"{key_type} key meets minimum. Recommended: {sizes['acceptable']} bits."
        }
    else:
        return {
            "risk_level": "acceptable",
            "recommendation": f"{key_type} key size is acceptable."
        }


def check_tls_version(version: str) -> Dict[str, Any]:
    """
    Check if TLS/SSL version is secure

    Args:
        version: TLS/SSL version string

    Returns:
        Dictionary with risk_level and details
    """
    for risk_level, versions in TLS_VERSIONS.items():
        if version in versions:
            if risk_level == "acceptable":
                return {
                    "risk_level": "acceptable",
                    "secure": True,
                    "message": f"{version} is acceptable"
                }
            else:
                return {
                    "risk_level": risk_level,
                    "secure": False,
                    "message": f"{version} is deprecated and insecure"
                }

    return {
        "risk_level": "info",
        "secure": None,
        "message": f"Unknown TLS version: {version}"
    }


def check_cipher_suite(cipher: str) -> Dict[str, Any]:
    """
    Check if cipher suite is secure

    Args:
        cipher: Cipher suite name

    Returns:
        Dictionary with risk_level and details
    """
    cipher_upper = cipher.upper()

    for risk_level, weak_ciphers in WEAK_CIPHER_SUITES.items():
        for weak_pattern in weak_ciphers:
            if weak_pattern in cipher_upper:
                return {
                    "risk_level": risk_level,
                    "secure": False,
                    "message": f"Weak cipher suite detected: {cipher}",
                    "pattern_matched": weak_pattern
                }

    return {
        "risk_level": "acceptable",
        "secure": True,
        "message": f"Cipher suite appears secure: {cipher}"
    }
