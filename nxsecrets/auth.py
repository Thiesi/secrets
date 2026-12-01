"""
Accounts: password hashing, server-side sessions, TOTP.

Sessions live in the database (revocable, "sign out everywhere"); the cookie
holds a random id, and the database only its SHA-256.
"""
import base64
import hashlib
import hmac
import secrets
import sqlite3
import struct
import time
from datetime import timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Request

from .config import settings
from .util import iso, now_iso, parse_iso, sha256_hex, utcnow

_hasher = PasswordHasher()
# Used to keep timing equal when an account doesn't exist.
_DUMMY_HASH = _hasher.hash("not a real password, only for timing")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerificationError, InvalidHashError):
        return False


def normalize_email(email: str) -> str:
    return (email or "").strip().lower()


def domain_allowed(email: str) -> bool:
    email = normalize_email(email)
    if email.count("@") != 1:
        return False
    local, domain = email.split("@")
    return bool(local) and domain in settings.domains


def confirm_manually(conn: sqlite3.Connection, user_id: int, actor_id: int | None, via: str) -> None:
    """Mark an address as confirmed without the mail link (operator/admin, e.g. while mail is broken)."""
    from datetime import timedelta as _td

    now = utcnow()
    conn.execute(
        "UPDATE users SET verified_at = COALESCE(verified_at, ?), confirmed_until = ?, reconfirm_sent_at = NULL WHERE id = ?",
        (iso(now), iso(now + _td(days=settings.reconfirm_days)), user_id),
    )
    target = conn.execute("SELECT email FROM users WHERE id = ?", (user_id,)).fetchone()[0]
    conn.execute("INSERT INTO audit (at, actor_id, action, target, detail) VALUES (?, ?, 'confirm_manually', ?, ?)",
                 (iso(now), actor_id, target, via))


# ── Sessions ──────────────────────────────────────────────────

def create_session(conn: sqlite3.Connection, user_id: int, stage: str, browser: str) -> str:
    sid = secrets.token_urlsafe(32)
    now = utcnow()
    max_age = timedelta(minutes=10) if stage == "totp" else timedelta(days=settings.session_max_days)
    conn.execute(
        "INSERT INTO sessions (id_hash, user_id, stage, created_at, last_seen_at, expires_at, browser) VALUES (?,?,?,?,?,?,?)",
        (sha256_hex(sid), user_id, stage, iso(now), iso(now), iso(now + max_age), browser),
    )
    return sid


def load_session(conn: sqlite3.Connection, sid: str | None) -> sqlite3.Row | None:
    if not sid:
        return None
    row = conn.execute(
        "SELECT s.*, u.email, u.name, u.is_admin, u.verified_at, u.disabled_at, u.lang, u.totp_enabled "
        "FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id_hash = ?",
        (sha256_hex(sid),),
    ).fetchone()
    if row is None:
        return None
    now = utcnow()
    idle_limit = parse_iso(row["last_seen_at"]) + timedelta(minutes=settings.session_idle_minutes)
    if parse_iso(row["expires_at"]) < now or idle_limit < now or row["disabled_at"]:
        conn.execute("DELETE FROM sessions WHERE id_hash = ?", (row["id_hash"],))
        return None
    if (now - parse_iso(row["last_seen_at"])).total_seconds() > 60:
        conn.execute("UPDATE sessions SET last_seen_at = ? WHERE id_hash = ?", (iso(now), row["id_hash"]))
    return row


def delete_session(conn: sqlite3.Connection, sid: str | None) -> None:
    if sid:
        conn.execute("DELETE FROM sessions WHERE id_hash = ?", (sha256_hex(sid),))


def current_user(conn: sqlite3.Connection, request: Request) -> sqlite3.Row | None:
    """The signed-in user (fully signed in, address confirmed), or None."""
    from .web import SESSION_COOKIE

    row = load_session(conn, request.cookies.get(SESSION_COOKIE))
    if row is None or row["stage"] != "full" or not row["verified_at"]:
        return None
    return row


# ── One-time tokens (confirm address, reset password, re-confirm) ──

def issue_token(conn: sqlite3.Connection, user_id: int, purpose: str, hours: int) -> str:
    token = secrets.token_urlsafe(32)
    conn.execute("UPDATE tokens SET used_at = ? WHERE user_id = ? AND purpose = ? AND used_at IS NULL",
                 (now_iso(), user_id, purpose))
    conn.execute(
        "INSERT INTO tokens (token_hash, user_id, purpose, created_at, expires_at) VALUES (?,?,?,?,?)",
        (sha256_hex(token), user_id, purpose, now_iso(), iso(utcnow() + timedelta(hours=hours))),
    )
    return token


def use_token(conn: sqlite3.Connection, token: str, purpose: str, consume: bool = True) -> sqlite3.Row | None:
    row = conn.execute(
        "SELECT * FROM tokens WHERE token_hash = ? AND purpose = ? AND used_at IS NULL",
        (sha256_hex(token or ""), purpose),
    ).fetchone()
    if row is None or parse_iso(row["expires_at"]) < utcnow():
        return None
    if consume:
        conn.execute("UPDATE tokens SET used_at = ? WHERE token_hash = ?", (now_iso(), row["token_hash"]))
    return row


# ── TOTP (RFC 6238: SHA-1, 6 digits, 30 s) ────────────────────

def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def totp_at(secret_b32: str, step: int) -> str:
    key = base64.b32decode(secret_b32)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def totp_check(secret_b32: str, code: str, last_step: int | None, now: float | None = None) -> int | None:
    """The matching time step (±1 for clock drift), or None. A step can't be used twice."""
    code = "".join(ch for ch in (code or "") if ch.isdigit())
    if len(code) != 6:
        return None
    step = int((now or time.time()) // 30)
    for candidate in (step - 1, step, step + 1):
        if (last_step is None or candidate > last_step) and hmac.compare_digest(totp_at(secret_b32, candidate), code):
            return candidate
    return None


def totp_uri(secret_b32: str, email: str) -> str:
    from urllib.parse import quote

    return f"otpauth://totp/{quote('BIH Secrets')}:{quote(email)}?secret={secret_b32}&issuer={quote('BIH Secrets')}"
