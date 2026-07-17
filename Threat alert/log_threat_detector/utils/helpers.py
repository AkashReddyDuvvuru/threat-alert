import hashlib
import hmac
import os


def generate_password_hash(password: str) -> str:
    """Small PBKDF2 fallback used by the SQLite bootstrap code."""
    salt = os.urandom(16).hex()
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 260000).hex()
    return f"pbkdf2_sha256${salt}${digest}"


def check_password_hash(stored: str, password: str) -> bool:
    try:
        scheme, salt, digest = stored.split("$", 2)
    except ValueError:
        return False
    if scheme != "pbkdf2_sha256":
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 260000).hex()
    return hmac.compare_digest(candidate, digest)
