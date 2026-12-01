"""Settings, read from the environment (prefix SECRETS_) or a .env file."""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SECRETS_", env_file=".env", extra="ignore")

    # Where the app lives
    base_url: str = "https://secrets.bihealth.org"
    db_path: str = "/var/lib/secrets/secrets.db"
    log_level: str = "INFO"
    dev_mode: bool = False          # relaxes peer check and secure cookies; mails go to the log

    # Network: requests must come through the gateway b-gw (comma-separated IPs).
    trusted_proxies: str = "193.175.174.20"
    # True (web01): a local Apache sits in front of the app (unix socket), so every request comes from it.
    # The app then trusts two headers that web01's Apache sets (and overwrites) itself:
    #   X-Secrets-Peer   = %{CONN_REMOTE_ADDR}  the real TCP peer, must be b-gw
    #   X-Secrets-Client = %{REMOTE_ADDR}       the client (mod_remoteip on web01 takes it from b-gw's XFF entry)
    # False: b-gw connects to the app directly.
    behind_local_proxy: bool = True
    peer_header: str = "x-secrets-peer"
    client_header: str = "x-secrets-client"
    cookie_secure: bool = True

    # Accounts
    allowed_domains: str = "bih-charite.de,charite.de,cfm-charite.de,dhzc-charite.de"
    session_idle_minutes: int = 8 * 60
    session_max_days: int = 7
    reconfirm_days: int = 365
    reconfirm_grace_days: int = 30
    min_password_length: int = 12

    # Limits for one-time links
    anon_max_hours: int = 7 * 24
    user_max_hours: int = 30 * 24
    user_max_views: int = 50
    max_recipients: int = 50
    max_ciphertext_bytes: int = 16 * 1024   # 10 KB secret + message + AES-GCM overhead
    max_passphrase_failures: int = 5
    metadata_retention_days: int = 90

    # Rate limits (per client IP unless noted)
    limit_anon_create_per_10min: int = 20
    limit_open_per_10min: int = 120
    limit_login_per_10min: int = 10
    limit_mail_forms_per_hour: int = 10
    limit_recipients_per_user_hour: int = 50

    # Mail: the local Postfix relays to smtp-out-sv.charite.de.
    # mail_enabled=false switches off only mails with one-time links to recipients (any address, possibly
    # external, where SPF matters). Account mails to registered work addresses always go out.
    mail_enabled: bool = True
    smtp_host: str = "localhost"
    smtp_port: int = 25
    smtp_starttls: bool = False
    smtp_timeout: int = 10
    mail_from_address: str = "secrets-noreply@bihealth.de"
    mail_from_name: str = "BIH Secrets"

    # Links in the footer (official BIH pages, so they stay current)
    imprint_url: str = "https://www.bihealth.org/en/imprint"
    privacy_url: str = "https://www.bihealth.org/en/privacy"
    accessibility_url: str = "https://www.bihealth.org/en/accessibility"
    contact_email: str = "bih-it-team@charite.de"

    @property
    def domains(self) -> list[str]:
        return [d.strip().lower() for d in self.allowed_domains.split(",") if d.strip()]

    @property
    def proxies(self) -> set[str]:
        return {p.strip() for p in self.trusted_proxies.split(",") if p.strip()}


settings = Settings()
