"""Second factors: TOTP codes and recovery codes, shared by the login and the confirmation of sensitive changes."""

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from crashdesk.db import utcnow
from crashdesk.models import RecoveryCode, User
from crashdesk.security import totp
from crashdesk.security.tokens import Keys, new_recovery_code, normalise_code

RECOVERY_CODES = 10


def has_second_factor(user: User) -> bool:
    return user.totp_enabled_at is not None or bool(user.passkeys)


def check_code(db: Session, keys: Keys, user: User, code: str) -> str | None:
    """'totp' or 'recovery' if the code is right (and then used up), otherwise None."""
    if any(character.isalpha() for character in code):
        normalised = normalise_code(code)
        if len(normalised) != 10:
            return None
        # One statement, so that two requests cannot both use the same code
        used = db.execute(
            update(RecoveryCode)
            .where(
                RecoveryCode.user_id == user.id,
                RecoveryCode.code_hash == keys.code_hash(normalised),
                RecoveryCode.used_at.is_(None),
            )
            .values(used_at=utcnow())
            .returning(RecoveryCode.id)
        ).first()
        return "recovery" if used else None
    if user.totp_enabled_at is None or user.totp_secret is None:
        return None
    secret = keys.decrypt(user.totp_secret)
    if secret is None:
        return None
    step = totp.matching_step(secret, code, user.totp_last_step)
    if step is None:
        return None
    # Only if no other request accepted a code of this step in the meantime
    accepted = db.execute(
        update(User)
        .where(User.id == user.id, (User.totp_last_step.is_(None)) | (User.totp_last_step < step))
        .values(totp_last_step=step)
        .returning(User.id)
    ).first()
    return "totp" if accepted else None


def remaining_codes(db: Session, user: User) -> int:
    return db.scalar(
        select(func.count())
        .select_from(RecoveryCode)
        .where(RecoveryCode.user_id == user.id, RecoveryCode.used_at.is_(None))
    )


def new_codes(db: Session, keys: Keys, user: User) -> list[str]:
    """A new set; the old codes stop working."""
    db.query(RecoveryCode).filter(RecoveryCode.user_id == user.id).delete()
    codes = [new_recovery_code() for _ in range(RECOVERY_CODES)]
    for code in codes:
        db.add(RecoveryCode(user_id=user.id, code_hash=keys.code_hash(code)))
    return codes
