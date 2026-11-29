"""Second RSA source location, used to exercise ambiguous static names."""

from cryptography.hazmat.primitives.asymmetric import rsa


def generate_backup_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)
