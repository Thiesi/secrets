"""Python mirror of static/js/crypto.js (link protocol v1), for tests."""
import hashlib
import json
import os
import unicodedata

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from nxsecrets.util import b64u_decode, b64u_encode, hkdf

AAD = b"secrets/v1"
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
    ct = AESGCM(hkdf(ikm, b"secrets/v1/key")).encrypt(iv, json.dumps(payload).encode(), AAD)
    body = {
        "id": link_id,
        "ciphertext": b64u_encode(ct),
        "iv": b64u_encode(iv),
        "salt": b64u_encode(salt) if salt else None,
        "kdf_iter": iterations if salt else None,
        "probe_hash": b64u_encode(hashlib.sha256(hkdf(k1, b"secrets/v1/probe")).digest()),
        "auth_hash": b64u_encode(hashlib.sha256(hkdf(ikm, b"secrets/v1/auth")).digest()),
    }
    return {"id": link_id, "k1": b64u_encode(k1), "body": body}


def probe(k1_text: str) -> str:
    return b64u_encode(hkdf(b64u_decode(k1_text), b"secrets/v1/probe"))


def auth(k1_text: str, passphrase: str | None = None, salt: str | None = None, iterations: int = TEST_ITERATIONS) -> str:
    ikm = _ikm(b64u_decode(k1_text), passphrase, b64u_decode(salt) if salt else None, iterations)
    return b64u_encode(hkdf(ikm, b"secrets/v1/auth"))


def decrypt(k1_text: str, ciphertext: str, iv: str, passphrase: str | None = None, salt: str | None = None,
            iterations: int = TEST_ITERATIONS) -> dict:
    ikm = _ikm(b64u_decode(k1_text), passphrase, b64u_decode(salt) if salt else None, iterations)
    plain = AESGCM(hkdf(ikm, b"secrets/v1/key")).decrypt(b64u_decode(iv), b64u_decode(ciphertext), AAD)
    return json.loads(plain)


def new_device() -> dict:
    private = ec.generate_private_key(ec.SECP256R1())
    public = private.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    return {"id": b64u_encode(os.urandom(16)), "key": b64u_encode(public), "private": private}


def _wrapping_key(private, public: str, link_id: str, device_id: str, epk: str, device_key: str) -> bytes:
    peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b64u_decode(public))
    return hkdf(private.exchange(ec.ECDH(), peer), f"secrets/v1/wrap/{link_id}/{device_id}/{epk}/{device_key}".encode())


def wrap_key(k1_text: str, link_id: str, device: dict) -> dict:
    once, iv = new_device(), os.urandom(12)
    key = _wrapping_key(once["private"], device["key"], link_id, device["id"], once["key"], device["key"])
    return {"device": device["id"], "epk": once["key"], "iv": b64u_encode(iv),
            "wrapped": b64u_encode(AESGCM(key).encrypt(iv, b64u_decode(k1_text), AAD))}


def unwrap_key(wrapped: dict, link_id: str, device: dict) -> str:
    key = _wrapping_key(device["private"], wrapped["epk"], link_id, device["id"], wrapped["epk"], device["key"])
    return b64u_encode(AESGCM(key).decrypt(b64u_decode(wrapped["iv"]), b64u_decode(wrapped["wrapped"]), AAD))
