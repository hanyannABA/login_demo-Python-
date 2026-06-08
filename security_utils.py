import base64
import hashlib
import hmac
import os
import secrets

from werkzeug.security import check_password_hash, generate_password_hash


OTP_LENGTH = 6


def hash_password(password):
    """Return a salted password hash for storage."""
    if not password:
        raise ValueError("password is required")
    return generate_password_hash(password)


def verify_password(password_hash, password):
    """Verify a plaintext password against a stored salted hash."""
    if not password_hash or not password:
        return False
    return check_password_hash(password_hash, password)


def generate_otp(length=OTP_LENGTH):
    """Generate a numeric one-time password."""
    if length <= 0:
        raise ValueError("OTP length must be positive")
    return "".join(secrets.choice("0123456789") for _ in range(length))


def verify_otp(expected_code, submitted_code, expected_phone=None, submitted_phone=None):
    """Verify OTP and optionally bind it to a phone number."""
    if not expected_code or not submitted_code:
        return False
    if expected_phone is not None and submitted_phone != expected_phone:
        return False
    return hmac.compare_digest(str(expected_code), str(submitted_code))


def _derive_key(secret):
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    if not secret:
        raise ValueError("secret key is required")
    return hashlib.sha256(secret).digest()


def _keystream(key, nonce, length):
    blocks = []
    counter = 0
    while sum(len(block) for block in blocks) < length:
        counter_bytes = counter.to_bytes(8, "big")
        blocks.append(hmac.new(key, nonce + counter_bytes, hashlib.sha256).digest())
        counter += 1
    return b"".join(blocks)[:length]


def encrypt_message(plaintext, secret):
    """
    Encrypt text with a symmetric key and attach an HMAC tag.

    This keeps the project dependency-free for coursework. In production, prefer
    a vetted AEAD primitive such as AES-GCM or ChaCha20-Poly1305 from
    cryptography.
    """
    if plaintext is None:
        raise ValueError("plaintext is required")
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")

    key = _derive_key(secret)
    nonce = os.urandom(16)
    stream = _keystream(key, nonce, len(plaintext))
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    token = nonce + tag + ciphertext
    return base64.urlsafe_b64encode(token).decode("ascii")


def decrypt_message(token, secret):
    """Decrypt a token created by encrypt_message and reject tampered data."""
    key = _derive_key(secret)
    try:
        raw = base64.urlsafe_b64decode(token.encode("ascii"))
    except (AttributeError, UnicodeEncodeError, ValueError) as exc:
        raise ValueError("invalid encrypted token") from exc

    if len(raw) < 48:
        raise ValueError("invalid encrypted token")

    nonce = raw[:16]
    tag = raw[16:48]
    ciphertext = raw[48:]
    expected_tag = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("encrypted token has been tampered with")

    stream = _keystream(key, nonce, len(ciphertext))
    plaintext = bytes(a ^ b for a, b in zip(ciphertext, stream))
    return plaintext.decode("utf-8")
