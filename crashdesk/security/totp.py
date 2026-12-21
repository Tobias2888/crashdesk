"""Time-based one-time codes (RFC 6238, as in authenticator apps)."""

import hmac
import io
import time

import pyotp
import qrcode
import qrcode.image.svg

STEP = 30


def new_secret() -> str:
    return pyotp.random_base32()


def provisioning_uri(secret: str, email: str, issuer: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)


def qr_svg(uri: str) -> str:
    """The QR code as SVG markup, made here from our own data (safe to put into the page)."""
    image = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    buffer = io.BytesIO()
    image.save(buffer)
    text = buffer.getvalue().decode()
    return text[text.index("<svg") :]


def matching_step(secret: str, code: str, last_step: int | None, now: float | None = None) -> int | None:
    """The time step of a correct code, or None. A code is accepted from the step before to the step after the current
    one (±30 s), and only if its step is newer than the last accepted one, so that a seen code cannot be used again."""
    code = "".join(character for character in code if character.isdigit())
    if len(code) != 6:
        return None
    now = time.time() if now is None else now
    totp = pyotp.TOTP(secret)
    current = int(now // STEP)
    for step in (current - 1, current, current + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(totp.at(step * STEP), code):
            return step
    return None
