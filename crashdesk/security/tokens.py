"""Random tokens, their hashes, and encryption of secrets kept in the database (TOTP secrets)."""

import base64
import hashlib
import hmac
import secrets

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Recovery codes: no letters that look alike (0/o, 1/l/i)
CODE_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"


def new_token(prefix: str = "") -> str:
    """A random token for links, cookies and API tokens (256 bits)."""
    return prefix + secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    """Tokens have enough entropy, so a plain SHA-256 is enough to store them without keeping them."""
    return hashlib.sha256(token.encode()).hexdigest()


def new_recovery_code() -> str:
    code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(10))
    return f"{code[:5]}-{code[5:]}"


def normalise_code(code: str) -> str:
    return "".join(character for character in code.lower() if character.isalnum())


class Keys:
    """Everything derived from SECRET_KEY. Changing SECRET_KEY makes stored TOTP secrets unreadable: everyone then has
    to sign in with a passkey or a recovery code and set up TOTP again."""

    def __init__(self, secret_key: str):
        def derive(purpose: bytes) -> bytes:
            return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=purpose).derive(secret_key.encode())

        self._fernet = Fernet(base64.urlsafe_b64encode(derive(b"crashdesk totp secrets")))
        self._code_key = derive(b"crashdesk recovery codes")

    def encrypt(self, text: str) -> str:
        return self._fernet.encrypt(text.encode()).decode()

    def decrypt(self, token: str) -> str | None:
        try:
            return self._fernet.decrypt(token.encode()).decode()
        except InvalidToken:
            return None

    def code_hash(self, code: str) -> str:
        return hmac.new(self._code_key, normalise_code(code).encode(), hashlib.sha256).hexdigest()
