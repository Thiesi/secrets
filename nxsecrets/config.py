"""Settings, read from the environment (prefix SECRETS_) or a .env file."""
import re

from pydantic_settings import BaseSettings, SettingsConfigDict

from .util import show_address


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SECRETS_", env_file=".env", extra="ignore")

    # Where the app lives
    # Lowercase: the redirect URI, the Origin check and the sign-out address are compared exactly. Texts and mailed
    # links use public_url.
    base_url: str = "https://secrets.networkxxiii.de"
    db_path: str = "/home/secrets/data/secrets.sqlite"
    log_level: str = "INFO"
    dev_mode: bool = False          # sign-in without the login service, mails go to the log, insecure cookies allowed
    cookie_secure: bool = True
    # The app runs behind Apache on 127.0.0.1; uvicorn --proxy-headers --forwarded-allow-ips 127.0.0.1 takes the
    # client address from Apache's X-Forwarded-For. Nothing else in the app reads forwarding headers.

    # Sign-in: the station's login service (login.NETWORKXXIII.de, Ory Hydra). Access needs the service grant.
    oidc_issuer: str = "https://login.networkxxiii.de"
    oidc_client_id: str = "secrets"
    oidc_client_secret: str = ""
    oidc_timeout: int = 10
    service: str = "secrets"            # must be in the nx_services claim
    admin_service: str = "secrets-admin"
    account_url: str = "https://login.NETWORKXXIII.de/account"
    session_idle_minutes: int = 8 * 60
    session_max_days: int = 7

    # Limits for one-time links (signed in only)
    user_max_hours: int = 30 * 24
    user_max_views: int = 50
    max_recipients: int = 50
    max_ciphertext_bytes: int = 16 * 1024   # 10 KB secret + message + AES-GCM overhead
    max_passphrase_failures: int = 5
    metadata_retention_days: int = 90
    max_devices: int = 10                   # browsers per account that can open incoming secrets
    device_retention_days: int = 180        # forget a browser that hasn't signed in for this long

    # Rate limits (per client IP unless noted)
    limit_open_per_10min: int = 120
    limit_login_per_10min: int = 30
    limit_recipients_per_user_hour: int = 50
    limit_key_lookups_per_user_hour: int = 200      # addresses a sender's browser may ask public keys for

    # Mail. "sendmail" pipes to the local MTA (Roanoke: send-only Postfix relaying to Mail.NETWORKXXIII.de);
    # "smtp" talks to smtp_host. mail_enabled=false switches off only the mails with one-time links to recipients
    # (any address); notifications to account holders always go out.
    mail_enabled: bool = True
    mail_transport: str = "sendmail"
    sendmail_path: str = "/usr/sbin/sendmail"
    smtp_host: str = "localhost"
    smtp_port: int = 25
    smtp_starttls: bool = False
    smtp_timeout: int = 10
    # Envelope sender, lowercase. The From header shows mail_from_shown.
    mail_from_address: str = "secrets-noreply@networkxxiii.de"
    mail_from_name: str = "NETWORK XXIII Secrets"

    # The station: header logo link, programme, legal pages, contact
    station_url: str = "https://NETWORKXXIII.de"
    channel: str = "Channel 5 · Grey sector"   # the programme slot (Thiesi; renumbered from 8 on 2026-12-17); empty hides it
    contact_email: str = "webmaster@NETWORKXXIII.de"

    @property
    def public_url(self) -> str:
        """base_url the way the station writes its addresses (NETWORKXXIII in capitals), for people to read."""
        return re.sub(r"//secrets\.networkxxiii\.de", "//Secrets.NETWORKXXIII.de", self.base_url.rstrip("/"), flags=re.I)

    @property
    def mail_from_shown(self) -> str:
        """mail_from_address as people read it in the From header. SPF, DKIM and DMARC alignment ignore case."""
        return show_address(self.mail_from_address)

    @property
    def station(self) -> str:
        return self.station_url.rstrip("/")


settings = Settings()
