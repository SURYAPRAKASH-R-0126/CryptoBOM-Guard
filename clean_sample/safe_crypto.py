import hashlib


def safe_digest(data: bytes) -> str:
    """Uses SHA-256 (approved hash, not MD5/SHA-1)."""
    return hashlib.sha256(data).hexdigest()


def safe_cipher_demo(key: bytes, nonce: bytes):
    """Uses AES-GCM authenticated encryption (approved mode, not ECB/DES/RC4)."""
    return AES.new(key, AES.MODE_GCM, nonce=nonce)
