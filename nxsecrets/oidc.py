"""
Sign-in through the station's login service (OpenID Connect, authorization code flow with PKCE S256).

The login service (Ory Hydra plus nxlogin) refuses accounts without the service grant before they ever reach
the callback; the app checks the nx_services claim again anyway.

The ID token comes straight from the token endpoint over a verified TLS connection, so its issuer is
established by TLS instead of the token signature (OpenID Connect Core 1.0, 3.1.3.7 step 6). The claims
are still checked: issuer, audience, expiry, nonce, and the service grant.
"""
import base64
import hashlib
import json
import secrets
import time
import urllib.parse
import urllib.request

from .config import settings


class SignInError(Exception):
    """The sign-in could not be completed. The message is for the log, not for the visitor."""


_discovery: dict | None = None
_discovered_at = 0.0


def _get_json(url: str, data: bytes | None = None, headers: dict | None = None) -> dict:
    if not url.startswith("https://") and not settings.dev_mode:
        raise SignInError(f"refusing non-https URL {url}")
    req = urllib.request.Request(url, data=data, headers={"Accept": "application/json", **(headers or {})})  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=settings.oidc_timeout) as resp:  # noqa: S310
            return json.loads(resp.read(256 * 1024))
    except urllib.error.HTTPError as exc:
        raise SignInError(f"{url}: HTTP {exc.code} {exc.read(2000)!r}") from exc
    except (OSError, ValueError) as exc:
        raise SignInError(f"{url}: {exc}") from exc


def discovery() -> dict:
    """The provider's metadata, cached for an hour."""
    global _discovery, _discovered_at
    if _discovery is None or time.time() - _discovered_at > 3600:
        meta = _get_json(settings.oidc_issuer.rstrip("/") + "/.well-known/openid-configuration")
        for key in ("issuer", "authorization_endpoint", "token_endpoint"):
            if not isinstance(meta.get(key), str):
                raise SignInError(f"discovery document lacks {key}")
        _discovery, _discovered_at = meta, time.time()
    return _discovery


def redirect_uri() -> str:
    return settings.base_url.rstrip("/") + "/auth/callback"


def new_login() -> dict:
    """Fresh state, nonce and PKCE verifier for one sign-in."""
    return {"state": secrets.token_urlsafe(24), "nonce": secrets.token_urlsafe(24), "verifier": secrets.token_urlsafe(48)}


def authorization_url(login: dict, *, silent: bool = False) -> str:
    challenge = base64.urlsafe_b64encode(hashlib.sha256(login["verifier"].encode()).digest()).rstrip(b"=").decode()
    params = {
        "response_type": "code", "client_id": settings.oidc_client_id, "redirect_uri": redirect_uri(),
        "scope": "openid email profile", "state": login["state"], "nonce": login["nonce"],
        "code_challenge": challenge, "code_challenge_method": "S256",
    }
    if silent:
        params["prompt"] = "none"   # the login service must not show anything: it signs in, or answers with an error
    return discovery()["authorization_endpoint"] + "?" + urllib.parse.urlencode(params)


def _b64json(part: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def exchange(code: str, login: dict) -> tuple[dict, str]:
    """Redeem the code at the token endpoint. Returns (checked ID token claims, raw ID token)."""
    meta = discovery()
    basic = base64.b64encode(
        f"{urllib.parse.quote(settings.oidc_client_id, safe='')}:{urllib.parse.quote(settings.oidc_client_secret, safe='')}".encode()
    ).decode()
    body = urllib.parse.urlencode({"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri(),
                                   "code_verifier": login["verifier"]}).encode()
    tokens = _get_json(meta["token_endpoint"], body, {"Authorization": f"Basic {basic}",
                                                      "Content-Type": "application/x-www-form-urlencoded"})
    raw = tokens.get("id_token")
    if not isinstance(raw, str) or raw.count(".") != 2:
        raise SignInError("token response without an ID token")
    try:
        claims = _b64json(raw.split(".")[1])
    except ValueError as exc:
        raise SignInError("unreadable ID token") from exc
    return check_claims(claims, login["nonce"], meta["issuer"]), raw


def check_claims(claims: dict, nonce: str, issuer: str) -> dict:
    aud = claims.get("aud")
    audiences = aud if isinstance(aud, list) else [aud]
    now = time.time()
    if claims.get("iss") != issuer:
        raise SignInError(f"issuer {claims.get('iss')!r} != {issuer!r}")
    if settings.oidc_client_id not in audiences or (len(audiences) > 1 and claims.get("azp") != settings.oidc_client_id):
        raise SignInError(f"audience {aud!r}")
    if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] < now - 60:
        raise SignInError("ID token expired")
    if not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
        raise SignInError("nonce mismatch")
    if not isinstance(claims.get("sub"), str) or not claims["sub"]:
        raise SignInError("no subject")
    if not claims.get("email") or claims.get("email_verified") is not True:
        raise SignInError("no verified e-mail address")
    services = claims.get("nx_services")
    if not isinstance(services, list) or settings.service not in services:
        raise NoAccess()
    return claims


class NoAccess(SignInError):
    """Signed in at the login service, but without the grant for this service."""


def logout_url(id_token: str | None) -> str | None:
    """The login service's sign-out (RP-initiated logout), back to our front page afterwards."""
    try:
        endpoint = discovery().get("end_session_endpoint")
    except SignInError:
        return None
    if not endpoint or not id_token:
        return None
    params = {"id_token_hint": id_token, "post_logout_redirect_uri": settings.base_url.rstrip("/") + "/",
              "state": secrets.token_urlsafe(16)}
    return endpoint + "?" + urllib.parse.urlencode(params)
