"""Settings an admin changes at run time, kept in the database."""

from sqlalchemy.orm import Session

from crashdesk.models import ServerSetting

REGISTRATION_MODES = ("open", "paused", "closed")
DEFAULTS = {
    # A new server starts closed: nobody can create an account without an invitation until an admin opens it
    "registration": "closed",
    "registration_message": "",
    # "on": people who register themselves must open a link sent by e-mail before they can log in (ignored without SMTP)
    "email_confirmation": "off",
}


def get(db: Session, name: str) -> str:
    row = db.get(ServerSetting, name)
    return row.value if row is not None else DEFAULTS[name]


def put(db: Session, name: str, value: str) -> None:
    if name not in DEFAULTS:
        raise KeyError(name)
    row = db.get(ServerSetting, name)
    if row is None:
        db.add(ServerSetting(name=name, value=value))
    else:
        row.value = value
