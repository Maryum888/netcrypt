import re

class PQCAnalyzer:
    """Analyzer for Post-Quantum Cryptography safety"""

    # Quantum-vulnerable algorithms (Shor's Algo targets)
    VULNERABLE_ALGOS = {
        r'RSA': ('ML-KEM (Kyber)', 'Relies on the integer factorization problem, which can be solved efficiently by a large-scale quantum computer using Shor\'s algorithm.'),
        r'Diffie-Hellman': ('ML-KEM (Kyber)', 'Relies on the discrete logarithm problem, which is vulnerable to Shor\'s algorithm.'),
        r'DH': ('ML-KEM (Kyber)', 'Relies on the discrete logarithm problem, which is vulnerable to Shor\'s algorithm.'),
        r'ECDH': ('ML-KEM (Kyber)', 'Elliptic Curve Cryptography relies on the discrete logarithm problem over elliptic curves, which is broken by Shor\'s algorithm.'),
        r'ECC': ('ML-KEM (Kyber) or ML-DSA (Dilithium)', 'Elliptic Curve Cryptography relies on the discrete logarithm problem over elliptic curves, which is broken by Shor\'s algorithm.'),
        r'Elliptic Curve': ('ML-KEM (Kyber) or ML-DSA (Dilithium)', 'Elliptic Curve Cryptography relies on the discrete logarithm problem over elliptic curves, which is broken by Shor\'s algorithm.'),
        r'DSA': ('ML-DSA (Dilithium)', 'Relies on the discrete logarithm problem, vulnerable to Shor\'s algorithm.'),
        r'ECDSA': ('ML-DSA (Dilithium)', 'Elliptic Curve Digital Signature Algorithm is vulnerable to Shor\'s algorithm.'),
        r'ElGamal': ('ML-KEM (Kyber)', 'Relies on the discrete logarithm problem, vulnerable to Shor\'s algorithm.'),
    }

    # Quantum-safe algorithms (NIST PQC Standards)
    SAFE_ALGOS = [
        r'Kyber', r'ML-KEM',
        r'Dilithium', r'ML-DSA',
        r'Falcon', r'FN-DSA',
        r'SPHINCS\+', r'SLH-DSA',
        r'XMSS', r'LMS',
        r'AES-256', r'ChaCha20', r'SHA-3', # Symmetric/Hash generally considered safe with larger keys
    ]

    @staticmethod
    def analyze(title: str, description: str):
        """
        Analyze vulnerability text to determine crypto algorithm and PQC safety.
        Returns: (algorithm, is_quantum_safe, recommendation, explanation)
        """
        text = f"{title} {description}"
        
        # 1. Check if explicitly quantum safe
        for algo in PQCAnalyzer.SAFE_ALGOS:
            if re.search(algo, text, re.IGNORECASE):
                return (algo.replace('\\', ''), True, "Algorithm is considered quantum-safe per NIST/CNSA standards.", "This algorithm is based on math problems (like lattice-based cryptography) believed to be resistant to both classical and quantum attacks.")

        # 2. Check for known vulnerable algorithms
        detected_algos = []
        recommendation = None
        explanation = None
        
        for pattern, (replacement, reason) in PQCAnalyzer.VULNERABLE_ALGOS.items():
            if re.search(pattern, text, re.IGNORECASE):
                algo_name = pattern.replace('\\', '')
                detected_algos.append(algo_name)
                if not recommendation:
                    recommendation = f"Replace {algo_name} with {replacement} for quantum resistance."
                    explanation = reason

        if detected_algos:
            algo_str = ", ".join(list(set(detected_algos)))
            return (algo_str, False, recommendation, explanation)

        # 3. No crypto algo detected or unknown
        return (None, False, None, None)
