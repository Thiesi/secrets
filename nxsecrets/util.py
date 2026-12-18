"""Small shared helpers: time, encoding, hashing, HKDF."""
import base64
import hashlib
import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone

ISO = "%Y-%m-%dT%H:%M:%SZ"
LINK_ID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")     # 16 bytes, base64url without padding


def show_address(addr: str | None) -> str:
    """A mail address the way people read it: the station's domain in capitals, other domains as stored.
    For display only. Stored and compared values stay lowercase."""
    return re.sub(r"@networkxxiii\.de$", "@NETWORKXXIII.de", addr or "", flags=re.I)


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime(ISO)


def now_iso() -> str:
    return iso(utcnow())


def parse_iso(value: str) -> datetime:
    return datetime.strptime(value, ISO).replace(tzinfo=timezone.utc)


def in_hours(hours: float) -> str:
    return iso(utcnow() + timedelta(hours=hours))


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def same(a: bytes | None, b: bytes | None) -> bool:
    return a is not None and b is not None and hmac.compare_digest(a, b)


def hkdf(ikm: bytes, info: bytes, length: int = 32, salt: bytes = b"") -> bytes:
    """RFC 5869 HKDF-SHA-256, as WebCrypto does it (empty salt = 32 zero bytes)."""
    prk = hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def new_token() -> str:
    return secrets.token_urlsafe(32)
