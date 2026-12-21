"""Passkeys (WebAuthn). The relying party is the host of PUBLIC_URL; browsers only allow passkeys over https (and on
localhost)."""

import json
from datetime import timedelta
from urllib.parse import urlsplit

import webauthn
from sqlalchemy import delete, select
from sqlalchemy.orm import Session
from webauthn.helpers import bytes_to_base64url
from webauthn.helpers.exceptions import InvalidAuthenticationResponse, InvalidRegistrationResponse
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from crashdesk.config import Settings
from crashdesk.db import utcnow
from crashdesk.models import Challenge, Passkey, User
from crashdesk.security.tokens import new_token, token_hash

CHALLENGE_TIME = timedelta(minutes=5)


class PasskeyError(ValueError):
    pass


def relying_party(settings: Settings) -> tuple[str, str]:
    parts = urlsplit(settings.public_url)
    return parts.hostname or "localhost", f"{parts.scheme}://{parts.netloc}"


def _descriptors(passkeys: list[Passkey]) -> list[PublicKeyCredentialDescriptor]:
    descriptors = []
    for passkey in passkeys:
        transports = []
        for transport in passkey.transports or []:
            try:
                transports.append(AuthenticatorTransport(transport))
            except ValueError:
                pass
        descriptors.append(PublicKeyCredentialDescriptor(id=passkey.credential_id, transports=transports or None))
    return descriptors


def _remember(db: Session, purpose: str, challenge: bytes, user: User | None) -> str:
    db.execute(delete(Challenge).where(Challenge.expires_at < utcnow()))
    token = new_token()
    db.add(
        Challenge(
            id=token_hash(token),
            purpose=purpose,
            user_id=user.id if user else None,
            challenge=challenge,
            expires_at=utcnow() + CHALLENGE_TIME,
        )
    )
    db.commit()
    return token


def _take(db: Session, token: str, purpose: str) -> Challenge:
    """A challenge is used once, whatever the outcome."""
    challenge = db.get(Challenge, token_hash(token)) if token else None
    if challenge is None or challenge.purpose != purpose:
        raise PasskeyError("The passkey request has expired, try again")
    db.delete(challenge)
    db.commit()
    if challenge.expires_at < utcnow():
        raise PasskeyError("The passkey request has expired, try again")
    return challenge


def registration_options(db: Session, settings: Settings, user: User) -> tuple[str, str]:
    """(options as JSON for the browser, challenge token for the cookie)"""
    rp_id, _ = relying_party(settings)
    options = webauthn.generate_registration_options(
        rp_id=rp_id,
        rp_name="Crashdesk",
        user_id=str(user.id).encode(),
        user_name=user.email,
        user_display_name=user.email,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,  # so that it can log in without typing the e-mail
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=_descriptors(user.passkeys),
    )
    return webauthn.options_to_json(options), _remember(db, "register", options.challenge, user)


def register(db: Session, settings: Settings, user: User, token: str, credential: dict, name: str) -> Passkey:
    challenge = _take(db, token, "register")
    if challenge.user_id != user.id:
        raise PasskeyError("The passkey request belongs to another login")
    rp_id, origin = relying_party(settings)
    try:
        verified = webauthn.verify_registration_response(
            credential=credential,
            expected_challenge=challenge.challenge,
            expected_rp_id=rp_id,
            expected_origin=origin,
            require_user_verification=True,
        )
    except (InvalidRegistrationResponse, ValueError, KeyError, TypeError) as error:
        raise PasskeyError("The passkey could not be checked") from error
    if db.scalar(select(Passkey.id).where(Passkey.credential_id == verified.credential_id)):
        raise PasskeyError("This passkey is already in use")
    transports = credential.get("response", {}).get("transports") or []
    passkey = Passkey(
        user_id=user.id,
        credential_id=verified.credential_id,
        public_key=verified.credential_public_key,
        sign_count=verified.sign_count,
        name=name,
        transports=[str(transport)[:20] for transport in transports][:8],
    )
    db.add(passkey)
    return passkey


def login_options(db: Session, settings: Settings, user: User | None) -> tuple[str, str]:
    """For a known user (second factor or confirmation): only their passkeys. Without: any passkey of this server."""
    rp_id, _ = relying_party(settings)
    options = webauthn.generate_authentication_options(
        rp_id=rp_id,
        allow_credentials=_descriptors(user.passkeys) if user else [],
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    return webauthn.options_to_json(options), _remember(db, "login", options.challenge, user)


def authenticate(db: Session, settings: Settings, token: str, credential: dict) -> Passkey:
    challenge = _take(db, token, "login")
    try:
        raw_id = webauthn.base64url_to_bytes(credential["rawId"])
    except (KeyError, TypeError, ValueError) as error:
        raise PasskeyError("The passkey answer is incomplete") from error
    passkey = db.scalar(select(Passkey).where(Passkey.credential_id == raw_id))
    if passkey is None or (challenge.user_id is not None and passkey.user_id != challenge.user_id):
        raise PasskeyError("This passkey is not known here")
    rp_id, origin = relying_party(settings)
    try:
        verified = webauthn.verify_authentication_response(
            credential=credential,
            expected_challenge=challenge.challenge,
            expected_rp_id=rp_id,
            expected_origin=origin,
            credential_public_key=passkey.public_key,
            credential_current_sign_count=passkey.sign_count,
            require_user_verification=True,
        )
    except (InvalidAuthenticationResponse, ValueError, KeyError, TypeError) as error:
        raise PasskeyError("The passkey could not be checked") from error
    passkey.sign_count = verified.new_sign_count
    passkey.last_used_at = utcnow()
    return passkey


def parse_credential(text: str) -> dict:
    try:
        value = json.loads(text)
    except ValueError as error:
        raise PasskeyError("The passkey answer is not readable") from error
    if not isinstance(value, dict):
        raise PasskeyError("The passkey answer is not readable")
    return value


__all__ = ["PasskeyError", "bytes_to_base64url"]
