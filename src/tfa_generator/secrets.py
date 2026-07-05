import base64
import os


def generate_secret(length: int = 20) -> str:
    """
    Generate a random Base32-encoded secret suitable for 2FA.

    :param length: number of random bytes before encoding (20 bytes = 160 bits,
                    the RFC 4226 recommended minimum).
    :return: Base32 string with padding removed.
    """
    random_bytes = os.urandom(length)
    return base64.b32encode(random_bytes).decode("utf-8").rstrip("=")


def normalize_secret(secret: str) -> bytes:
    """Pad and decode a Base32 secret string into raw bytes."""
    secret = secret.strip().upper().replace(" ", "")
    secret_length = len(secret)
    pad_length = (8 - (secret_length % 8)) % 8
    padding = "=" * pad_length
    secret_key = base64.b32decode(secret + padding)
    return secret_key
