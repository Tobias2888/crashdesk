# Crashdesk

Self-hosted server that collects crash reports and logs of many apps. People get accounts with required two-factor
login, create apps, and look at, search and download what their apps sent in a web UI.

Version 1.2.0. Docker images: `ghcr.io/tobias2888/crashdesk`.

Licence: [AGPL-3.0](LICENSE). You may run and change it freely; if you offer a changed version to others over a
network, you have to publish your changes.

## Run it

```bash
cp .env.example .env          # fill in POSTGRES_PASSWORD, DATABASE_URL, SECRET_KEY, PUBLIC_URL
docker compose up -d          # Crashdesk on 127.0.0.1:8000 and PostgreSQL
docker compose exec crashdesk crashdesk create-admin you@example.org
```

Then log in at `PUBLIC_URL`, set up the second step, and create an app: its settings page shows the address the app
sends its crash reports to (`crashdesk create-app` does the same on the command line). Apps only send to `https://`, so put a reverse
proxy with a certificate in front: `docker compose --profile caddy up -d` starts Caddy with the `Caddyfile`.

Images: `ghcr.io/tobias2888/crashdesk` with the tags `1.2.3`, `1.2`, `1` and `latest`. The compose file uses `:1`, so
`docker compose pull && docker compose up -d` brings updates without breaking changes. The database is updated at
every start.

## Accounts

- **Registration** is *closed* on a new server: only invited people can create an account. An admin can
  open or pause it in the admin panel. The first admin is made with `crashdesk create-admin <e-mail>`.
- With registration open, new accounts can start right away. In the admin panel, *New accounts must confirm their
  e-mail address* (off by default, no effect without SMTP) makes them open a link from a mail first. Without it, nobody checks that
  an address belongs to the person who typed it, and the register form says when an address is taken.
- **Two-factor login is required.** After the first login every account sets up an authenticator app (TOTP) or a
  passkey before it can see anything, and gets 10 one-time recovery codes. 2FA cannot be switched off; the last
  second factor cannot be removed.
- **Passkeys** log in without a password, and also work as the second step after it. Each one gets a name.
  Passkeys need the exact `PUBLIC_URL` and https (or `localhost`).
- Removing a factor, new recovery codes, a new password, a new app key or deleting an app need a fresh confirmation
  (password + code, or a passkey) from the last 10 minutes. Each such change is listed under
  *Recent activity* on the account page, and e-mailed to the account if SMTP is set up.
- **Password reset** by e-mail link (30 minutes, once); it logs out every session, and the second step stays. Without
  SMTP, an admin makes the link (24 hours, once) in the admin panel, or `crashdesk reset-password <e-mail>` prints it.
- **Sessions** are listed with browser, network (last part of the address hidden), start and last activity; each can be
  ended, or all others at once.
- Lost every factor and all recovery codes: an admin resets it in the admin panel, or `crashdesk reset-2fa <e-mail>`.
- `SECRET_KEY` encrypts the TOTP secrets: if it changes, everyone has to set up their authenticator app again.

## Logs

Apps send normal logs in two ways:

**Line by line**: `POST /v1/apps/<app key>/logs`, `Content-Type: application/json`, at most 1 MB and 500 lines:

```json
{
  "version": "1.2.0", "system": "Linux, 64 bit", "install": "a1b2c3", "session": "run-42",
  "entries": [
    {"time": "2026-12-21T10:00:02Z", "level": "error", "logger": "audio",
     "message": "Device lost", "fields": {"device": "usb", "xruns": 3}}
  ]
}
```

Only `entries` and each line's `message` are required. `time` is ISO 8601 or seconds since 1970 (times more than a
day ahead or 30 days back are replaced by the arrival time); `level` is `trace`, `debug`, `info`, `notice`,
`warning`, `error`, `critical` or a number; up to 20 `fields` with plain values. `install` and `session` are any
anonymous ids of the app's choice; lines with the same `session` form one run.

**Whole files**: `POST /v1/apps/<app key>/logfile?version=&system=&install=&name=`, `Content-Type: text/plain`,
UTF-8, at most 2 MB (stored compressed).

Answers: `204` stored, `400`/`413`/`422` refused, `404` unknown app, `429` over a limit (try again later). Each app
has its own limits, set by its owners: the lowest level kept (default `info`; lower lines are dropped), lines per
minute (600) and data per day (50 MB).

In the web UI, an app's **Logs** page shows the newest lines first and filters by level, time, version, `field=value`,
install, session and words in the message. "this run" opens all lines of a session in order with the line marked.
The current filter can be downloaded as `.jsonl` or `.txt`, and owners can delete what it shows. **Log files** lists
the files, to view or download.

## Alerts

On an app's settings page, owners choose **when**:

- a new crash problem,
- a crash is back in a newer version (needs function names in the stack, like `MyApp(_ZN5Mixer7processEv+0x40)`;
  builds with addresses only change them with every build, so their crashes count as new problems),
- more than N crashes in an hour, more than N error lines in an hour,
- a log line contains a text.

and **where**: e-mail to members of the app, and webhooks with plain JSON, Discord or Slack messages. Each rule tells
at most once an hour (new problems: each once, at most 20 an hour). Every webhook call carries
`X-Crashdesk-Signature: sha256=<HMAC-SHA256 of the body with the webhook's signing secret>` and is tried up to 3 times;
failures are shown with the webhook. **Test** sends a test alert at once.

Webhooks only go to public `https://` addresses, so that nobody can reach the server's own network through them.
`ALLOW_PRIVATE_WEBHOOKS=true` allows private addresses and `http://` (e.g. a chat server next to Crashdesk).

## Import from SYNTRA's old crash server

```bash
docker compose cp ./reports crashdesk:/tmp/reports     # the --folder of the old server
docker compose exec crashdesk crashdesk import-reports /tmp/reports --app syntra
```

Every report goes through the same checks as a new one and keeps its arrival time; no alerts are sent.

## Retention

Every hour (and with `crashdesk maintenance`) Crashdesk deletes crash reports, problems, log lines and log files
older than the app's retention (default 90 days), plus expired logins, links and invitations. Log lines live in one
PostgreSQL partition per day, so days older than every app's retention are dropped as a whole.

## Crashes in the web UI

An app's page lists its crash *problems*, most frequent first (or by last seen / newest), filtered by version. A
problem shows where it crashed, the systems it happened on and every kept report with its stack. Everything can be
downloaded: one report as `.json`, a problem with all its reports as `.zip`. Owners can delete reports and problems.

## Admin panel

For admins (`/admin`): list and search users (created, last login, second step, number of apps), lock and unlock
accounts (locking ends their sessions and stops their API tokens), send a password reset link (admins never see or set
passwords; without SMTP they get the link to pass on), reset someone's second step, make or remove admins, **delete accounts for good** (typing the address to
confirm; apps they own alone are deleted only if chosen), invite people to create an account, and set
registration to open, paused (with a message) or closed. Every change needs a fresh confirmation and is written to the
audit log, which the panel shows.

## Apps and API tokens

Anyone logged in can create apps. People who have an account find
invitations on their Apps page and accept or decline them there; with SMTP set up, only once their address is
confirmed (otherwise the link is needed). An app has owners and members; owners invite people (by e-mail or with a link), change roles,
replace the key and delete the app. A **read-only API token** (account page) is made for chosen apps, may expire,
is shown once and stored only as a hash:

```bash
curl -H "Authorization: Bearer cd_..." https://crashes.example.org/api/v1/apps
```

| Endpoint | |
|---|---|
| `GET /api/v1/apps` | apps the token may read |
| `GET /api/v1/apps/<slug>/problems?version=&sort=count\|last\|first&page=` | problems, 50 per page |
| `GET /api/v1/apps/<slug>/problems/<id>` | a problem with its reports |
| `GET /api/v1/apps/<slug>/problems/<id>/download` | the same as `.zip` |
| `GET /api/v1/apps/<slug>/logs?level=&range=1h\|24h\|7d\|30d\|all&version=&session=&install=&field=&q=&before=` | log lines, 100 per page, `next` for the following page |
| `GET /api/v1/apps/<slug>/logfiles` | the log files |
| `GET /api/v1/apps/<slug>/logfiles/<id>` | one log file as text |

## E-mail

E-mail is optional. Without `SMTP_HOST` and `SMTP_FROM`:

| | With SMTP | Without |
|---|---|---|
| Invitations | mailed | the link is shown once to whoever invites, to pass on |
| Forgotten password | link by mail | an admin makes a link, or `crashdesk reset-password <e-mail>` |
| Security notices | mailed, and on the account page | on the account page (*Recent activity*) |
| Alerts | e-mail and webhooks | webhooks |
| Confirming addresses | if switched on | skipped |

Whoever is shown a link could also open it themselves, so accounts made that way stay marked *not confirmed*, and
every link an admin makes is in the audit log.

The admin panel shows the SMTP settings in use (never the password) and has a **Send test mail** button that sends
right away and shows why it failed, if it does. `crashdesk send-test-mail you@example.org` does the same on the
command line.

## Health checks

- `GET /health/live`: the process runs.
- `GET /health/ready`: the database can be reached and is up to date. The image's `HEALTHCHECK` uses this one.

## Crash reports

`POST /v1/apps/<app key>/crash` with `Content-Type: application/json` and a JSON object of at most 32 KB that has
exactly the fields `format` (1), `id` (UUID), `version` (`1.2.3`), `system`, `seconds`, `reason` (`SIGSEGV`,
`0xc0000005`, `exception`, `terminate` or `signal`), `message` and `stack` (1 to 64 frames, at least one containing the
app's marker). Everything else is refused.

Answers: `204` stored, `400`/`413`/`422` refused for good (do not send again), `404` unknown app, `429` too many
from this sender (10 per hour and app), `503` storage full: try again later.

Reports with the same version, reason and top stack frames form a *problem*. Every report counts, but only the first
50 of a problem are kept, and an app has at most 2000 problems.

The app key is public: it goes into the app's builds and only says which app a report belongs to. It cannot prove that
a report is genuine, so everything received is treated as untrusted.

Apps built for the old single-app server post to `/v1/crash`; set `LEGACY_CRASH_APP` to the slug of their app.

## Development

```bash
uv sync
uv run pytest            # starts a throwaway PostgreSQL in Docker, or uses TEST_DATABASE_URL
uv run ruff format . && uv run ruff check .
```

A change to `crashdesk/models.py` needs a migration:

```bash
uv run python -c "from alembic import command; from crashdesk.migrate import alembic_config; \
command.revision(alembic_config('postgresql+psycopg://...'), message='what changed', autogenerate=True, rev_id='0002')"
```

Releases: push a tag `vX.Y.Z`; the workflow runs the tests and publishes the image.
