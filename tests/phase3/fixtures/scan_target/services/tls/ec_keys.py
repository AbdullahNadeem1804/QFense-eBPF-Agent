"""TLS elliptic-curve key fixture for the Phase 3 static scan."""

from cryptography.hazmat.primitives.asymmetric import ec


def generate_tls_key():
    return ec.generate_private_key(ec.SECP256R1())
