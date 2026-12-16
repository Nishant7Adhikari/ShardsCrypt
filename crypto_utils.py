"""
AES-256-GCM encryption with a password-derived key (scrypt).

- scrypt is deliberately slow/memory-hard, so guessing your password is expensive.
- GCM is authenticated: if the password is wrong or the ciphertext was altered,
  decryption raises an error instead of silently returning garbage.
"""

import os
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SALT_LEN = 16
NONCE_LEN = 12
KEY_LEN = 32  # 32 bytes = AES-256

# scrypt cost parameters. N=2**15 takes a few hundred ms on typical hardware -
# slow enough to meaningfully slow down password guessing, fast enough to not
# be annoying for a single file.
SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1


def derive_key(password: str, salt: bytes) -> bytes:
    # scrypt needs ~128*N*r bytes of working memory; OpenSSL's default cap (32MB)
    # is too low for our N/r, so raise it explicitly.
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=KEY_LEN,
        maxmem=128 * 1024 * 1024,
    )


def encrypt(plaintext: bytes, password: str):
    """Returns (ciphertext_with_tag, salt, nonce)."""
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = derive_key(password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return ciphertext, salt, nonce


def decrypt(ciphertext: bytes, password: str, salt: bytes, nonce: bytes) -> bytes:
    """Raises cryptography.exceptions.InvalidTag on wrong password or corrupted data."""
    key = derive_key(password, salt)
    return AESGCM(key).decrypt(nonce, ciphertext, None)
