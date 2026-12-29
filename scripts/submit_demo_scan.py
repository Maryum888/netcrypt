import urllib.request
import json
import uuid
import datetime
import sys

# Configuration
ADMIN_URL = "http://localhost:8000"
API_KEY = "agent-api-key-change-this-in-production"  # Match the one in backend/.env

def submit_demo_scan():
    scan_id = str(uuid.uuid4())
    print(f"Generating demo scan: {scan_id}")

    # Mock Scan Result with Crypto Findings
    scan_result = {
        "agent_id": "demo-agent-pqc-test",
        "agent_hostname": "demo-ubuntu-server",
        "agent_ip": "192.168.1.99",
        "scan_id": scan_id,
        "scan_started_at": datetime.datetime.utcnow().isoformat(),
        "scan_completed_at": datetime.datetime.utcnow().isoformat(),
        "os_info": {"os": "Linux", "version": "22.04", "platform": "Ubuntu"},
        "total_vulnerabilities": 3,
        "critical_count": 0,
        "high_count": 1,
        "medium_count": 1,
        "low_count": 0,
        "info_count": 1,
        "scanned_services": ["HTTPS", "SSH"],
        "scanned_ports": [443, 22],
        "vulnerabilities": [
            # Finding 1: Vulnerable RSA
            {
                "title": "Weak SSL Certificate: RSA-2048",
                "description": "Server certificate uses RSA-2048 key exchange which is vulnerable to Shor's algorithm.",
                "category": "crypto",
                "type": "weak_algorithm",
                "risk_level": "medium",
                "affected_resource": "192.168.1.99:443",
                "port": 443,
                "protocol": "TLSv1.2",
                "encryption_algorithm": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                "remediation": "Upgrade to hybrid Post-Quantum crypto keys.",
                "cve_ids": [],
                "cwe_ids": ["CWE-327"],
                "scanner_module": "pqc_demo_script",
                "confidence": 1.0
            },
            # Finding 2: Safe Kyber (Hypothetical)
            {
                "title": "Quantum Safe Service",
                "description": "Server supports ML-KEM (Kyber) key exchange.",
                "category": "crypto",
                "type": "weak_algorithm",
                "risk_level": "info",
                "affected_resource": "192.168.1.99:8443",
                "port": 8443,
                "protocol": "TLSv1.3",
                "encryption_algorithm": "TLS_AES_256_GCM_SHA384_ML_KEM_1024",
                "remediation": "Configuration is optimal.",
                "cve_ids": [],
                "cwe_ids": [],
                "scanner_module": "pqc_demo_script",
                "confidence": 1.0
            },
             # Finding 3: Vulnerable ECC
            {
                "title": "Weak Key Exchange: Elliptic Curve",
                "description": "Service uses standard ECDH (Elliptic Curve Diffie-Hellman).",
                "category": "crypto",
                "type": "weak_algorithm",
                "risk_level": "high",
                "affected_resource": "192.168.1.99:22",
                "port": 22,
                "protocol": "SSH-2.0",
                "encryption_algorithm": "curve25519-sha256",
                "remediation": "Plan migration to PQC algorithms.",
                "cve_ids": [],
                "cwe_ids": ["CWE-327"],
                "scanner_module": "pqc_demo_script",
                "confidence": 1.0
            }
        ]
    }

    # Register Dummy Agent First
    try:
        agent_data = {
            "agent_id": "demo-agent-pqc-test",
            "hostname": "demo-ubuntu-server",
            "ip_address": "192.168.1.99",
            "status": "online",
            "last_seen": datetime.datetime.utcnow().isoformat(),
            "current_scan_id": None,
            "total_scans_completed": 10
        }
        req = urllib.request.Request(
            f"{ADMIN_URL}/api/v1/agents/register",
            data=json.dumps(agent_data).encode('utf-8'),
            headers={'Content-Type': 'application/json', 'X-API-Key': API_KEY}
        )
        urllib.request.urlopen(req)
        print("✓ Registered demo agent")
    except Exception as e:
        pass # Might already exist

    # Submit Scan
    try:
        req = urllib.request.Request(
            f"{ADMIN_URL}/api/v1/scans/submit",
            data=json.dumps(scan_result).encode('utf-8'),
            headers={'Content-Type': 'application/json', 'X-API-Key': API_KEY}
        )
        response = urllib.request.urlopen(req)
        print(f"✓ Scan submitted successfully! (HTTP {response.getcode()})")
        print(f"\nGo to {ADMIN_URL.replace(':8000', ':3000')}/scans to see the PQC Analysis.")
        
    except urllib.error.HTTPError as e:
        print(f"✗ Failed: {e}")
        print(e.read().decode())

if __name__ == "__main__":
    submit_demo_scan()
