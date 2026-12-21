"""Settings, all from environment variables, so that no secret is ever part of the repository."""

import os
from dataclasses import dataclass, field


def _flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    database_url: str
    secret_key: str
    # The address people open in their browser, e.g. https://crashes.example.org (needed for passkeys and e-mail links)
    public_url: str = "http://localhost:8000"
    # Take the sender's address from the last entry of X-Forwarded-For. Only when the server cannot be reached
    # without the proxy, otherwise anyone can get around the limits per sender.
    behind_proxy: bool = False
    # Old clients that post to /v1/crash without an app key: their reports go to the app with this slug
    legacy_crash_app: str = ""
    # Webhooks may go to private addresses (e.g. a chat server in the same network) and over plain http
    allow_private_webhooks: bool = False
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = field(default="", repr=False)
    smtp_from: str = ""

    @classmethod
    def from_env(cls) -> "Settings":
        database_url = os.environ.get("DATABASE_URL", "")
        secret_key = os.environ.get("SECRET_KEY", "")
        if not database_url:
            raise RuntimeError("DATABASE_URL is not set, e.g. postgresql+psycopg://crashdesk:<password>@db/crashdesk")
        if len(secret_key) < 32:
            raise RuntimeError("SECRET_KEY must be set to at least 32 random characters (e.g. `openssl rand -hex 32`)")
        return cls(
            database_url=database_url,
            secret_key=secret_key,
            public_url=os.environ.get("PUBLIC_URL", cls.public_url).rstrip("/"),
            behind_proxy=_flag("BEHIND_PROXY"),
            legacy_crash_app=os.environ.get("LEGACY_CRASH_APP", ""),
            allow_private_webhooks=_flag("ALLOW_PRIVATE_WEBHOOKS"),
            smtp_host=os.environ.get("SMTP_HOST", ""),
            smtp_port=int(os.environ.get("SMTP_PORT", "587")),
            smtp_user=os.environ.get("SMTP_USER", ""),
            smtp_password=os.environ.get("SMTP_PASSWORD", ""),
            smtp_from=os.environ.get("SMTP_FROM", ""),
        )
