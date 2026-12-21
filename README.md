# Crashdesk

Self-hosted server that collects crash reports and logs of many apps. People get accounts with required two-factor
login, create apps, and look at, search and download what their apps sent in a web UI.

> Work in progress. Done: crash intake, PostgreSQL storage, health checks, Docker image, accounts with required
> 2FA (authenticator app, passkeys, recovery codes), apps with members and invitations, read-only API tokens.
> Coming: crash and log viewer, admin panel, log intake, alerts.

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

- **Registration** is *closed* on a new server: only people invited by e-mail can create an account. An admin can
  open or pause it (admin panel, coming). The first admin is made with `crashdesk create-admin <e-mail>`.
- **Two-factor login is required.** After the first login every account sets up an authenticator app (TOTP) or a
  passkey before it can see anything, and gets 10 one-time recovery codes. 2FA cannot be switched off; the last
  second factor cannot be removed.
- **Passkeys** log in without a password, and also work as the second step after it. Each one gets a name.
  Passkeys need the exact `PUBLIC_URL` and https (or `localhost`).
- Removing a factor, new recovery codes, a new password, a new app key or deleting an app need a fresh confirmation
  (password + code, or a passkey) from the last 10 minutes. Each such change is e-mailed to the account.
- **Password reset** by e-mail link (30 minutes, once); it logs out every session, and the second step stays.
- **Sessions** are listed with browser, network (last part of the address hidden), start and last activity; each can be
  ended, or all others at once.
- Lost every factor and all recovery codes: `crashdesk reset-2fa <e-mail>` (or the admin panel, coming).
- `SECRET_KEY` encrypts the TOTP secrets: if it changes, everyone has to set up their authenticator app again.

## Apps and API tokens

Anyone logged in can create apps. An app has owners and members; owners invite people by e-mail, change roles,
replace the key and delete the app. A **read-only API token** (account page) is made for chosen apps, may expire,
is shown once and stored only as a hash:

```bash
curl -H "Authorization: Bearer cd_..." https://crashes.example.org/api/v1/apps
```

## E-mail

`crashdesk send-test-mail you@example.org` checks the SMTP settings. Without SMTP, mails are only logged.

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
