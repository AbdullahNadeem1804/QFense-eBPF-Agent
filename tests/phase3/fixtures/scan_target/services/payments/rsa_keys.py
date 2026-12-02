"""Payment key generation fixture for the Phase 3 static scan.

The QFense-CBOM-Scanner parses this import with Python AST and records an RSA
finding. The file is intentionally small so the scan output is stable.
"""

from cryptography.hazmat.primitives.asymmetric import rsa


def generate_payment_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
