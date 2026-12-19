"""
Incoming: secrets that were mailed to the signed-in person, openable without the mail.

A link's key (k1) is only in the mail; the server never keeps it. So that the Incoming page can open a link,
every browser someone signs in with creates a P-256 key pair and registers the public half here as a "device"
(static/js/device.js). A sender's browser asks for the recipient's public keys and encrypts k1 for each of them
(crypto.js wrapKey). Only the browser holding the private half can undo that; it then opens the link through the
same /api/s/<id>/reveal as the mailed link, so views, passphrases and notifications work the same.

Links without a key for this browser (sent before it was set up) are listed, but need the mail.
"""
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field, field_validator

from . import throttle
from .api import _b64, error
from .auth import current_user
from .config import settings
from .db import db
from .i18n import _
from .pages import page_user, render
from .util import LINK_ID_RE, b64u_decode, b64u_encode, now_iso
from .web import browser_family, check_csrf, check_csrf_header

router = APIRouter()


def _signed_out():
    return error(401, "signed_out", _("Your session has ended. Please sign in again."))


@router.get("/incoming")
def incoming_page(request: Request):
    with db() as conn:
        user = page_user(conn, request)
    if user is None:
        return RedirectResponse("/login?next=/incoming", status_code=303)
    return render(request, "incoming.html", user=user, nav="incoming")


# ── Browsers ───────────────────────────────────────────────────

class Device(BaseModel):
    id: str
    key: str

    @field_validator("id")
    @classmethod
    def _id(cls, v):
        if not LINK_ID_RE.fullmatch(v):
            raise ValueError("bad id")
        return v

    @field_validator("key")
    @classmethod
    def _key(cls, v):
        if b64u_decode(_b64(v, 65))[0] != 4:
            raise ValueError("not an uncompressed P-256 point")
        return v


@router.post("/api/device", dependencies=[Depends(check_csrf_header)])
def register_device(request: Request, body: Device):
    """Called once per session by every signed-in page; ties this session to the browser's key."""
    browser, key = browser_family(request.headers.get("user-agent")), b64u_decode(body.key)
    with db() as conn:
        user = current_user(conn, request)
        if user is None:
            return _signed_out()
        known = conn.execute("SELECT user_id, public_key FROM devices WHERE id = ?", (body.id,)).fetchone()
        if known is None:
            conn.execute("INSERT INTO devices (id, user_id, public_key, browser, created_at, last_seen_at) VALUES (?,?,?,?,?,?)",
                         (body.id, user["user_id"], key, browser, now_iso(), now_iso()))
        elif known["user_id"] != user["user_id"] or known["public_key"] != key:
            return error(409, "conflict", "device id in use")   # the browser makes a new key
        else:
            conn.execute("UPDATE devices SET browser = ?, last_seen_at = ? WHERE id = ?", (browser, now_iso(), body.id))
        conn.execute("UPDATE sessions SET device_id = ? WHERE id_hash = ?", (body.id, user["id_hash"]))
        # Too many browsers: forget the ones that haven't been used for the longest time.
        conn.execute("DELETE FROM devices WHERE user_id = ? AND id != ? AND id NOT IN"
                     " (SELECT id FROM devices WHERE user_id = ? AND id != ? ORDER BY last_seen_at DESC, rowid DESC LIMIT ?)",
                     (user["user_id"], body.id, user["user_id"], body.id, settings.max_devices - 1))
    return {"device": body.id}


@router.post("/account/devices/remove")
def remove_device(request: Request, device: str = Form(""), csrf: str = Form("")):
    """Forgets a browser's key and ends its sessions here (otherwise its next page would register it again)."""
    check_csrf(request, csrf)
    with db() as conn:
        user = page_user(conn, request)
        if user is None:
            return RedirectResponse("/login?next=/account", status_code=303)
        own = conn.execute("SELECT 1 FROM devices WHERE id = ? AND user_id = ?", (device, user["user_id"])).fetchone()
        if own is None or device == user["device_id"]:
            return RedirectResponse("/account", status_code=303)
        conn.execute("DELETE FROM sessions WHERE device_id = ? AND user_id = ?", (device, user["user_id"]))
        conn.execute("DELETE FROM devices WHERE id = ?", (device,))   # cascades to the keys encrypted for it
    return RedirectResponse("/account?done=device_removed", status_code=303)


# ── Sending ────────────────────────────────────────────────────

class Lookup(BaseModel):
    addresses: list[str] = Field(min_length=1, max_length=settings.max_recipients)


@router.post("/api/keys", dependencies=[Depends(check_csrf_header)])
def public_keys(request: Request, body: Lookup):
    """Public keys of the recipients' browsers, for the sender's browser. Addresses without any are left out."""
    with db() as conn:
        user = current_user(conn, request)
        if user is None:
            return _signed_out()
        # This tells a signed-in sender who uses Secrets, so it's limited to what sending needs.
        key, limit = ("key_lookups", user["user_id"]), settings.limit_key_lookups_per_user_hour
        addresses = list(dict.fromkeys(a.strip().lower() for a in body.addresses))
        if throttle.remaining(key, limit, 3600) < len(addresses):
            return error(429, "rate_limited", _("Too many attempts. Please wait a few minutes."))
        for _addr in addresses:
            throttle.allow(key, limit, 3600)
        found: dict[str, list] = {}
        for addr in addresses:
            rows = conn.execute("SELECT d.id, d.public_key FROM devices d JOIN users u ON u.id = d.user_id"
                                " WHERE u.email = ? AND u.disabled_at IS NULL", (addr,)).fetchall()
            if rows:
                found[addr] = [{"id": r["id"], "key": b64u_encode(r["public_key"])} for r in rows]
    return {"devices": found}


# ── Receiving ──────────────────────────────────────────────────

@router.post("/api/incoming", dependencies=[Depends(check_csrf_header)])
def incoming(request: Request):
    """What is waiting for the signed-in person. The page asks every few seconds, so this doesn't count as
    activity: a page left open doesn't keep the session alive. The sender's label is theirs and stays out."""
    with db() as conn:
        user = current_user(conn, request, touch=False)
        if user is None:
            return _signed_out()
        rows = conn.execute(
            "SELECT l.id, l.expires_at, l.max_views - l.views AS views_left, l.salt, l.kdf_iter, d.at,"
            " u.name, u.email, k.epk, k.iv, k.wrapped"
            " FROM deliveries d JOIN links l ON l.id = d.link_id JOIN shares s ON s.id = l.share_id JOIN users u ON u.id = s.user_id"
            " LEFT JOIN link_keys k ON k.link_id = l.id AND k.device_id = ?"
            " WHERE d.recipient = ? AND l.state = 'active' AND l.expires_at > ? ORDER BY d.at DESC, l.rowid DESC",
            (user["device_id"], user["email"], now_iso())).fetchall()
    return {"device": user["device_id"], "items": [{
        "id": r["id"], "sender": {"name": r["name"], "email": r["email"]}, "sent_at": r["at"], "expires_at": r["expires_at"],
        "views_left": r["views_left"], "salt": b64u_encode(r["salt"]) if r["salt"] else None, "kdf_iter": r["kdf_iter"],
        "key": {k: b64u_encode(r[k]) for k in ("epk", "iv", "wrapped")} if r["wrapped"] else None,
    } for r in rows]}
