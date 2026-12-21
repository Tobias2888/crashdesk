"""A software passkey and a client that fills in forms like a browser."""

import base64
import hashlib
import json
import os
import re
import struct
import time
from concurrent.futures import Executor, Future
from urllib.parse import urlsplit

import cbor2
import pyotp
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class ImmediateExecutor(Executor):
    """Runs mail jobs at once, so that tests see the mails."""

    def submit(self, fn, /, *args, **kwargs):
        future: Future = Future()
        future.set_result(fn(*args, **kwargs))
        return future


class SoftPasskey:
    """A passkey in software, answering like a platform authenticator (attestation 'none', ES256, user verified)."""

    def __init__(self, origin: str = "http://testserver"):
        self.origin = origin
        self.rp_id = urlsplit(origin).hostname
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(32)
        self.user_handle = b""
        self.sign_count = 0

    def _client_data(self, kind: str, challenge: str, origin: str | None) -> bytes:
        data = {"type": kind, "challenge": challenge, "origin": origin or self.origin, "crossOrigin": False}
        return json.dumps(data).encode()

    def _auth_data(self, attested: bytes = b"") -> bytes:
        flags = 0x01 | 0x04 | (0x40 if attested else 0)  # user present, user verified, attested data
        rp_hash = hashlib.sha256(self.rp_id.encode()).digest()
        return rp_hash + bytes([flags]) + struct.pack(">I", self.sign_count) + attested

    def create(self, options: dict, origin: str | None = None) -> dict:
        self.user_handle = unb64(options["user"]["id"])
        numbers = self.key.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32, "big"), -3: numbers.y.to_bytes(32, "big")})
        attested = bytes(16) + struct.pack(">H", len(self.credential_id)) + self.credential_id + cose
        attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": self._auth_data(attested)})
        return {
            "id": b64(self.credential_id),
            "rawId": b64(self.credential_id),
            "type": "public-key",
            "clientExtensionResults": {},
            "response": {
                "clientDataJSON": b64(self._client_data("webauthn.create", options["challenge"], origin)),
                "attestationObject": b64(attestation),
                "transports": ["internal"],
            },
        }

    def get(self, options: dict, origin: str | None = None) -> dict:
        self.sign_count += 1
        client_data = self._client_data("webauthn.get", options["challenge"], origin)
        auth_data = self._auth_data()
        signature = self.key.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
        return {
            "id": b64(self.credential_id),
            "rawId": b64(self.credential_id),
            "type": "public-key",
            "clientExtensionResults": {},
            "response": {
                "clientDataJSON": b64(client_data),
                "authenticatorData": b64(auth_data),
                "signature": b64(signature),
                "userHandle": b64(self.user_handle),
            },
        }


class Browser:
    """Wraps the test client: reads the CSRF token from pages and sends it with forms and scripts."""

    def __init__(self, client: TestClient):
        self.client = client

    @property
    def csrf(self) -> str:
        token = self.client.cookies.get("crashdesk_csrf")
        if token is None:
            self.client.get("/login")
            token = self.client.cookies.get("crashdesk_csrf")
        return token

    def get(self, path: str, **kwargs):
        return self.client.get(path, follow_redirects=False, **kwargs)

    def post(self, path: str, data: dict | None = None, **kwargs):
        form = {"csrf": self.csrf, **(data or {})}
        return self.client.post(path, data=form, follow_redirects=False, **kwargs)

    def post_json(self, path: str, body: dict | None = None):
        headers = {"X-CSRF-Token": self.csrf, "Accept": "application/json"}
        return self.client.post(path, json=body or {}, headers=headers, follow_redirects=False)

    def follow(self, response):
        while response.status_code in (302, 303, 307):
            response = self.client.get(response.headers["location"], follow_redirects=False)
        return response

    # ---- whole flows ----

    def login(self, email: str, password: str, totp_secret: str | None = None, at: float | None = None):
        response = self.post("/login", {"email": email, "password": password})
        if totp_secret and response.headers.get("location", "").startswith("/login/second-factor"):
            code = pyotp.TOTP(totp_secret).at(at if at is not None else time.time())
            response = self.post("/login/second-factor", {"code": code})
        return response

    def add_totp(self, at: float) -> tuple[str, list[str]]:
        """Sets up TOTP from the setup page. Returns the secret and the recovery codes (if it was the first factor)."""
        page = self.get("/account/totp").text
        secret = re.search(r"<code>([A-Z2-7]+)</code>", page).group(1)
        response = self.post("/account/totp", {"code": pyotp.TOTP(secret).at(at)})
        assert response.status_code == 303, response.text
        codes = []
        if response.headers["location"] == "/account/recovery-codes":
            codes = re.findall(r"<span>([a-z2-9]{5}-[a-z2-9]{5})</span>", self.get("/account/recovery-codes").text)
        return secret, codes

    def add_passkey(self, passkey: SoftPasskey, name: str = "Laptop"):
        options = self.post_json("/account/passkeys/options")
        assert options.status_code == 200, options.text
        return self.post_json("/account/passkeys", {"name": name, "credential": passkey.create(options.json())})

    def passkey_login(self, passkey: SoftPasskey, next: str = "/"):
        options = self.post_json("/login/passkey/options").json()
        return self.post_json("/login/passkey", {"next": next, "credential": passkey.get(options)})

    def confirm(self, password: str, totp_secret: str, at: float) -> None:
        code = pyotp.TOTP(totp_secret).at(at)
        response = self.post("/account/confirm", {"password": password, "code": code, "next": "/account"})
        assert response.status_code == 303, response.text
