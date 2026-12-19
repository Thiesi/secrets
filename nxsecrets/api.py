"""
JSON API for one-time links.

The browser encrypts; the server stores ciphertext plus two hashes:
  probe = HKDF(k1, "secrets/v1/probe")          proves the full link (with #k1)
  auth  = HKDF(k1 [+ passphrase], "secrets/v1/auth")  proves the passphrase too
Knowing only the link id (it appears in the web server's access log) gets you nothing.

Creating links needs a signed-in account with the service grant. Opening them
needs only the link.

For recipients who use Secrets themselves, the sender's browser also encrypts k1 for each of their browsers
(WrappedKey), so the Incoming page can open the link without the mail. The server can't read those either.
See incoming.py.
"""
import json
import logging
import sqlite3
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator

from . import notify, throttle
from .auth import current_user
from .config import settings
from .db import db
from .i18n import _
from .util import LINK_ID_RE, b64u_decode, b64u_encode, hkdf, in_hours, now_iso, parse_iso, same, sha256, utcnow
from .web import browser_family, check_csrf_header, client_ip

logger = logging.getLogger("nxsecrets.api")
router = APIRouter()

PROBE_INFO = b"secrets/v1/probe"
BAD_ADDRESS_CHARS = set(" ,;<>\r\n\t")
MIN_KDF_ITER, MAX_KDF_ITER = 100_000, 5_000_000


# ── Request models ─────────────────────────────────────────────

def _b64(value: str, length: int | None = None, max_len: int | None = None) -> str:
    try:
        raw = b64u_decode(value)
    except Exception as exc:  # noqa: BLE001
        raise ValueError("invalid encoding") from exc
    if length is not None and len(raw) != length:
        raise ValueError("wrong length")
    if max_len is not None and not 0 < len(raw) <= max_len:
        raise ValueError("too large")
    return value


class WrappedKey(BaseModel):
    """k1, encrypted in the sender's browser for one browser of the recipient (crypto.js wrapKey)."""
    device: str
    epk: str
    iv: str
    wrapped: str

    @field_validator("device")
    @classmethod
    def _d(cls, v):
        if not LINK_ID_RE.fullmatch(v):
            raise ValueError("bad id")
        return v

    @field_validator("epk")
    @classmethod
    def _e(cls, v):
        return _b64(v, 65)

    @field_validator("iv")
    @classmethod
    def _iv(cls, v):
        return _b64(v, 12)

    @field_validator("wrapped")
    @classmethod
    def _w(cls, v):
        return _b64(v, 48)


class LinkIn(BaseModel):
    id: str
    ciphertext: str
    iv: str
    salt: str | None = None
    kdf_iter: int | None = None
    probe_hash: str
    auth_hash: str
    recipient: str | None = None
    k1: str | None = None          # only when the server should mail this link; used once, never stored
    keys: list[WrappedKey] = Field(default_factory=list, max_length=settings.max_recipients * settings.max_devices)

    @field_validator("id")
    @classmethod
    def _id(cls, v):
        if not LINK_ID_RE.fullmatch(v):
            raise ValueError("bad id")
        return v

    @field_validator("ciphertext")
    @classmethod
    def _ct(cls, v):
        return _b64(v, max_len=settings.max_ciphertext_bytes)

    @field_validator("iv")
    @classmethod
    def _iv(cls, v):
        return _b64(v, 12)

    @field_validator("salt")
    @classmethod
    def _salt(cls, v):
        return None if v is None else _b64(v, 16)

    @field_validator("probe_hash", "auth_hash", "k1")
    @classmethod
    def _h(cls, v):
        return None if v is None else _b64(v, 32)

    @field_validator("kdf_iter")
    @classmethod
    def _iter(cls, v):
        if v is not None and not MIN_KDF_ITER <= v <= MAX_KDF_ITER:
            raise ValueError("bad iteration count")
        return v


class UserCreate(BaseModel):
    links: list[LinkIn] = Field(min_length=1)
    hours: int = Field(ge=1)
    max_views: int = Field(ge=1)
    mode: Literal["single", "personal", "shared"] = "single"
    label: str | None = Field(default=None, max_length=200)
    kind: str | None = Field(default=None, max_length=40)
    notify_open: bool = False
    notify_expire: bool = False
    copy_to_me: bool = False
    # mode "shared": the one link is mailed to all of these
    shared_recipients: list[str] = Field(default_factory=list)
    shared_k1: str | None = None

    @field_validator("shared_k1")
    @classmethod
    def _k1(cls, v):
        return None if v is None else _b64(v, 32)


class Probe(BaseModel):
    probe: str

    @field_validator("probe")
    @classmethod
    def _p(cls, v):
        return _b64(v, 32)


class Reveal(Probe):
    auth: str

    @field_validator("auth")
    @classmethod
    def _a(cls, v):
        return _b64(v, 32)


# ── Helpers ────────────────────────────────────────────────────

def error(status: int, code: str, message: str, **extra) -> JSONResponse:
    return JSONResponse({"error": code, "message": message, **extra}, status_code=status)


def link_url(link_id: str, k1: str) -> str:
    return f"{settings.public_url}/s/{link_id}#{k1}"


def _insert_share(conn, *, user_id, label, kind, mode, has_pass, max_views, hours, notify_open, notify_expire) -> int:
    cur = conn.execute(
        "INSERT INTO shares (user_id, label, kind, mode, has_passphrase, max_views, notify_open, notify_expire, created_at, expires_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?)",
        (user_id, label, kind, mode, int(has_pass), max_views, int(notify_open), int(notify_expire), now_iso(), in_hours(hours)),
    )
    return cur.lastrowid


def _insert_link(conn, share_id: int, link: LinkIn, max_views: int, hours: int) -> None:
    if conn.execute("SELECT 1 FROM links WHERE id = ?", (link.id,)).fetchone():
        raise HTTPException(status_code=409, detail="id collision")  # 2^-128; the page just retries
    conn.execute(
        "INSERT INTO links (id, share_id, recipient, ciphertext, iv, salt, kdf_iter, probe_hash, auth_hash, max_views, created_at, expires_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (link.id, share_id, link.recipient, b64u_decode(link.ciphertext), b64u_decode(link.iv),
         b64u_decode(link.salt) if link.salt else None, link.kdf_iter,
         b64u_decode(link.probe_hash), b64u_decode(link.auth_hash), max_views, now_iso(), in_hours(hours)),
    )


def _deliver(conn, link: LinkIn, addresses: list[str]) -> None:
    """Puts a mailed link on the recipients' Incoming pages, with the keys for their browsers. Keys for anyone
    the link isn't mailed to are dropped."""
    for addr in addresses:
        conn.execute("INSERT OR IGNORE INTO deliveries (recipient, link_id, at) VALUES (?,?,?)", (addr, link.id, now_iso()))
    for key in link.keys:
        owner = conn.execute("SELECT u.email FROM devices d JOIN users u ON u.id = d.user_id WHERE d.id = ?", (key.device,)).fetchone()
        if owner is not None and owner["email"] in addresses:
            conn.execute("INSERT OR IGNORE INTO link_keys (link_id, device_id, epk, iv, wrapped) VALUES (?,?,?,?,?)",
                         (link.id, key.device, b64u_decode(key.epk), b64u_decode(key.iv), b64u_decode(key.wrapped)))


def event(conn, share_id: int, link_id: str | None, type_: str, *, browser=None, detail=None) -> None:
    conn.execute(
        "INSERT INTO events (share_id, link_id, at, type, browser, detail) VALUES (?,?,?,?,?,?)",
        (share_id, link_id, now_iso(), type_, browser, detail),
    )


def end_link(conn, link_id: str, state: str) -> None:
    """Delete the ciphertext and the recipients' keys for good and close the share once all its links have ended."""
    conn.execute(
        "UPDATE links SET state = ?, ended_at = ?, ciphertext = NULL, iv = NULL, salt = NULL WHERE id = ? AND state = 'active'",
        (state, now_iso(), link_id),
    )
    conn.execute("DELETE FROM link_keys WHERE link_id = ?", (link_id,))
    share_id = conn.execute("SELECT share_id FROM links WHERE id = ?", (link_id,)).fetchone()[0]
    if not conn.execute("SELECT 1 FROM links WHERE share_id = ? AND state = 'active'", (share_id,)).fetchone():
        conn.execute("UPDATE shares SET closed_at = COALESCE(closed_at, ?) WHERE id = ?", (now_iso(), share_id))


def _load_link(conn, link_id: str) -> sqlite3.Row | None:
    if not LINK_ID_RE.fullmatch(link_id):
        return None
    row = conn.execute(
        "SELECT l.*, s.user_id, s.label, s.notify_open, s.has_passphrase, u.name AS sender_name, u.email AS sender_email, u.lang AS sender_lang"
        " FROM links l JOIN shares s ON s.id = l.share_id LEFT JOIN users u ON u.id = s.user_id WHERE l.id = ?",
        (link_id,),
    ).fetchone()
    if row is not None and row["state"] == "active" and parse_iso(row["expires_at"]) <= utcnow():
        end_link(conn, link_id, "expired")
        event(conn, row["share_id"], link_id, "expired")
        row = _load_link(conn, link_id)
    return row


def _throttle_open(request: Request) -> None:
    if not throttle.allow(("open", client_ip(request)), settings.limit_open_per_10min, 600):
        raise HTTPException(status_code=429, detail=_("Too many attempts. Please wait a few minutes."))


# ── Signed in ──────────────────────────────────────────────────

@router.post("/api/secrets", dependencies=[Depends(check_csrf_header)])
def user_create(request: Request, body: UserCreate):
    with db() as conn:
        user = current_user(conn, request)
        if user is None:
            return error(401, "signed_out", _("Your session has ended. Please sign in again."))
        if body.hours > settings.user_max_hours:
            return error(400, "limit", _("Links are valid for at most {n} days.", n=settings.user_max_hours // 24))
        if body.max_views > settings.user_max_views:
            return error(400, "limit", _("A link can be opened at most {n} times.", n=settings.user_max_views))
        if len(body.links) > settings.max_recipients:
            return error(400, "limit", _("At most {n} recipients at once.", n=settings.max_recipients))
        if body.mode != "personal" and len(body.links) != 1:
            return error(400, "bad_request", "one link expected")
        has_pass = body.links[0].salt is not None
        if any((lk.salt is not None) != has_pass for lk in body.links):
            return error(400, "bad_request", "inconsistent passphrase")

        def bad_address(addr: str) -> bool:
            return addr.count("@") != 1 or any(c in addr for c in BAD_ADDRESS_CHARS) or len(addr) > 254

        # (recipient, link, k1) for every mail to send. The k1 must belong to its link, so a mail
        # can only ever contain a link to this site and this secret, never a URL the client chose.
        to_mail: list[tuple[str, LinkIn, str]] = []
        for lk in body.links:
            if lk.recipient:
                lk.recipient = lk.recipient.strip().lower()
                if bad_address(lk.recipient):
                    return error(400, "bad_recipient", _("Please check the e-mail address {a}.", a=lk.recipient))
                if lk.k1:
                    to_mail.append((lk.recipient, lk, lk.k1))
        if body.shared_recipients:
            if body.mode != "shared" or not body.shared_k1:
                return error(400, "bad_request", "shared recipients need mode 'shared' and its key")
            if len(body.shared_recipients) > settings.max_recipients:
                return error(400, "limit", _("At most {n} recipients at once.", n=settings.max_recipients))
            for addr in dict.fromkeys(a.strip().lower() for a in body.shared_recipients):
                if bad_address(addr):
                    return error(400, "bad_recipient", _("Please check the e-mail address {a}.", a=addr))
                to_mail.append((addr, body.links[0], body.shared_k1))
        for _addr, lk, k1 in to_mail:
            if not same(sha256(hkdf(b64u_decode(k1), PROBE_INFO)), b64u_decode(lk.probe_hash)):
                return error(400, "bad_request", "key does not match")
        if to_mail:
            if not settings.mail_enabled and not settings.dev_mode:
                return error(503, "mail_off", _("Sending e-mail is switched off at the moment. Copy the link instead."))
            key = ("recipients", user["user_id"])
            if throttle.remaining(key, settings.limit_recipients_per_user_hour, 3600) < len(to_mail):
                return error(429, "rate_limited", _("You have reached the hourly limit for e-mails. Copy the links instead or try again later."))
            for _item in to_mail:
                throttle.allow(key, settings.limit_recipients_per_user_hour, 3600)

        share_id = _insert_share(conn, user_id=user["user_id"], label=body.label, kind=body.kind, mode=body.mode,
                                 has_pass=has_pass, max_views=body.max_views, hours=body.hours,
                                 notify_open=body.notify_open, notify_expire=body.notify_expire)
        for lk in body.links:
            _insert_link(conn, share_id, lk, body.max_views, body.hours)
            event(conn, share_id, lk.id, "created", detail=lk.recipient)
        for addr, lk, k1 in to_mail:
            notify.link_to_recipient(user, addr, link_url(lk.id, k1), body.hours, body.max_views, has_pass)
            conn.execute("UPDATE links SET mailed_at = ? WHERE id = ?", (now_iso(), lk.id))
            event(conn, share_id, lk.id, "mailed", detail=addr)
        for lk in body.links:
            _deliver(conn, lk, [addr for addr, mailed, _k in to_mail if mailed.id == lk.id])
        if to_mail and body.copy_to_me:
            notify.copy_to_sender(user, [addr for addr, _lk, _k in to_mail], body.label)
    return {"share_id": share_id, "expires_at": in_hours(body.hours), "mailed": len(to_mail)}


# ── Recipient ──────────────────────────────────────────────────

GONE_MESSAGES = {
    "consumed": "This link has already been opened as often as allowed, and the secret was deleted.",
    "expired": "This link has expired, and the secret was deleted.",
    "revoked": "The sender has revoked this link.",
    "destroyed": "The passphrase was entered wrongly too often, so the secret was deleted.",
}


@router.post("/api/s/{link_id}/info", dependencies=[Depends(check_csrf_header)])
def link_info(request: Request, link_id: str, body: Probe):
    _throttle_open(request)
    with db() as conn:
        row = _load_link(conn, link_id)
        if row is None or not same(sha256(b64u_decode(body.probe)), row["probe_hash"]):
            return error(404, "not_found", _("This link doesn't exist. Please check that you copied it completely."))
        if row["state"] != "active":
            return error(410, row["state"], _(GONE_MESSAGES[row["state"]]))
        return {
            "sender": {"name": row["sender_name"], "email": row["sender_email"]} if row["sender_email"] else None,
            "expires_at": row["expires_at"],
            "views_left": row["max_views"] - row["views"],
            "passphrase": row["salt"] is not None,
            "salt": b64u_encode(row["salt"]) if row["salt"] else None,
            "kdf_iter": row["kdf_iter"],
        }


@router.post("/api/s/{link_id}/reveal", dependencies=[Depends(check_csrf_header)])
def link_reveal(request: Request, link_id: str, body: Reveal):
    _throttle_open(request)
    browser = browser_family(request.headers.get("user-agent"))
    with db() as conn:
        row = _load_link(conn, link_id)
        if row is None or not same(sha256(b64u_decode(body.probe)), row["probe_hash"]):
            return error(404, "not_found", _("This link doesn't exist. Please check that you copied it completely."))
        if row["state"] != "active":
            return error(410, row["state"], _(GONE_MESSAGES[row["state"]]))
        if not same(sha256(b64u_decode(body.auth)), row["auth_hash"]):
            failures = row["failures"] + 1
            conn.execute("UPDATE links SET failures = ? WHERE id = ?", (failures, link_id))
            event(conn, row["share_id"], link_id, "failed", browser=browser)
            left = settings.max_passphrase_failures - failures
            if left <= 0:
                end_link(conn, link_id, "destroyed")
                event(conn, row["share_id"], link_id, "destroyed")
                notify.destroyed(row)
                return error(410, "destroyed", _(GONE_MESSAGES["destroyed"]))
            return error(403, "wrong_passphrase", _("Wrong passphrase. Attempts left: {n}", n=left), attempts_left=left)

        views = row["views"] + 1
        payload = {"ciphertext": b64u_encode(row["ciphertext"]), "iv": b64u_encode(row["iv"]),
                   "views_left": row["max_views"] - views, "last": views >= row["max_views"]}
        conn.execute("UPDATE links SET views = ?, last_view_at = ? WHERE id = ?", (views, now_iso(), link_id))
        event(conn, row["share_id"], link_id, "opened", browser=browser,
              detail=json.dumps({"view": views, "of": row["max_views"]}))
        if views >= row["max_views"]:
            end_link(conn, link_id, "consumed")
        if row["notify_open"]:
            notify.opened(row, views, browser)
    return payload
