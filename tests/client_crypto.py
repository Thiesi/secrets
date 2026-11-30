"""Python mirror of static/js/crypto.js (link protocol v1), for tests."""
import hashlib
import json
import os
import unicodedata

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bihsecrets.util import b64u_decode, b64u_encode, hkdf

AAD = b"bih-secrets/v1"
TEST_ITERATIONS = 100_000   # the minimum the server accepts; the browser uses 600 000


def _ikm(k1: bytes, passphrase: str | None, salt: bytes | None, iterations: int) -> bytes:
    if not passphrase:
        return k1
    stretched = hashlib.pbkdf2_hmac("sha256", unicodedata.normalize("NFC", passphrase).encode(), salt, iterations, 32)
    return k1 + stretched


def create_link(payload: dict, passphrase: str | None = None, iterations: int = TEST_ITERATIONS,
                k1: bytes | None = None, link_id: str | None = None, salt: bytes | None = None, iv: bytes | None = None):
    k1 = k1 or os.urandom(32)
    link_id = link_id or b64u_encode(os.urandom(16))
    salt = (salt or os.urandom(16)) if passphrase else None
    iv = iv or os.urandom(12)
    ikm = _ikm(k1, passphrase, salt, iterations)
    ct = AESGCM(hkdf(ikm, b"bih-secrets/v1/key")).encrypt(iv, json.dumps(payload).encode(), AAD)
    body = {
        "id": link_id,
        "ciphertext": b64u_encode(ct),
        "iv": b64u_encode(iv),
        "salt": b64u_encode(salt) if salt else None,
        "kdf_iter": iterations if salt else None,
        "probe_hash": b64u_encode(hashlib.sha256(hkdf(k1, b"bih-secrets/v1/probe")).digest()),
        "auth_hash": b64u_encode(hashlib.sha256(hkdf(ikm, b"bih-secrets/v1/auth")).digest()),
    }
    return {"id": link_id, "k1": b64u_encode(k1), "body": body}


def probe(k1_text: str) -> str:
    return b64u_encode(hkdf(b64u_decode(k1_text), b"bih-secrets/v1/probe"))


def auth(k1_text: str, passphrase: str | None = None, salt: str | None = None, iterations: int = TEST_ITERATIONS) -> str:
    ikm = _ikm(b64u_decode(k1_text), passphrase, b64u_decode(salt) if salt else None, iterations)
    return b64u_encode(hkdf(ikm, b"bih-secrets/v1/auth"))


def decrypt(k1_text: str, ciphertext: str, iv: str, passphrase: str | None = None, salt: str | None = None,
            iterations: int = TEST_ITERATIONS) -> dict:
    ikm = _ikm(b64u_decode(k1_text), passphrase, b64u_decode(salt) if salt else None, iterations)
    plain = AESGCM(hkdf(ikm, b"bih-secrets/v1/key")).decrypt(b64u_decode(iv), b64u_decode(ciphertext), AAD)
    return json.loads(plain)
