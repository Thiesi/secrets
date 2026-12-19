"""
Sessions. Who someone is comes from the station's login service (oidc.py); this
module only keeps the app's own sign-in session.

Sessions live in the database (revocable, "sign out everywhere"); the cookie
holds a random id, and the database only its SHA-256.
"""
import secrets
import sqlite3
from datetime import timedelta

from fastapi import Request

from .config import settings
from .util import iso, now_iso, parse_iso, sha256_hex, utcnow


def upsert_user(conn: sqlite3.Connection, claims: dict) -> sqlite3.Row:
    """Create or refresh the account for a verified sign-in. Address, name and admin role follow the login service."""
    sub, email = claims["sub"], (claims.get("email") or "").strip().lower()
    name = " ".join(str(claims.get("name") or "").split())[:100] or email.split("@")[0]
    is_admin = int(settings.admin_service in (claims.get("nx_services") or []))
    row = conn.execute("SELECT id FROM users WHERE sub = ?", (sub,)).fetchone()
    if row is None:
        conn.execute("INSERT INTO users (sub, email, name, is_admin, created_at, last_login_at) VALUES (?,?,?,?,?,?)",
                     (sub, email, name, is_admin, now_iso(), now_iso()))
        conn.execute("INSERT INTO audit (at, action, target) VALUES (?, 'first_sign_in', ?)", (now_iso(), email))
    else:
        conn.execute("UPDATE users SET email = ?, name = ?, is_admin = ?, last_login_at = ? WHERE id = ?",
                     (email, name, is_admin, now_iso(), row["id"]))
    return conn.execute("SELECT * FROM users WHERE sub = ?", (sub,)).fetchone()


def create_session(conn: sqlite3.Connection, user_id: int, browser: str, id_token: str | None = None) -> str:
    sid = secrets.token_urlsafe(32)
    now = utcnow()
    conn.execute(
        "INSERT INTO sessions (id_hash, user_id, created_at, last_seen_at, expires_at, browser, id_token) VALUES (?,?,?,?,?,?,?)",
        (sha256_hex(sid), user_id, iso(now), iso(now), iso(now + timedelta(days=settings.session_max_days)), browser, id_token),
    )
    return sid


def load_session(conn: sqlite3.Connection, sid: str | None, touch: bool = True) -> sqlite3.Row | None:
    """touch=False: for requests a page sends by itself, which must not keep an abandoned session alive."""
    if not sid:
        return None
    row = conn.execute(
        "SELECT s.*, u.sub, u.email, u.name, u.is_admin, u.disabled_at, u.lang "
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
    if touch and (now - parse_iso(row["last_seen_at"])).total_seconds() > 60:
        conn.execute("UPDATE sessions SET last_seen_at = ? WHERE id_hash = ?", (iso(now), row["id_hash"]))
    return row


def delete_session(conn: sqlite3.Connection, sid: str | None) -> str | None:
    """Ends the session; returns its ID token (for the login service's sign-out), if any."""
    if not sid:
        return None
    row = conn.execute("SELECT id_token FROM sessions WHERE id_hash = ?", (sha256_hex(sid),)).fetchone()
    conn.execute("DELETE FROM sessions WHERE id_hash = ?", (sha256_hex(sid),))
    return row["id_token"] if row else None


def current_user(conn: sqlite3.Connection, request: Request, touch: bool = True) -> sqlite3.Row | None:
    """The signed-in user, or None."""
    from .web import SESSION_COOKIE

    return load_session(conn, request.cookies.get(SESSION_COOKIE), touch)
