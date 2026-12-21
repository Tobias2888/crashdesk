# Crashdesk

Self-hosted server that collects crash reports and logs of many apps. People get accounts with required two-factor
login, create apps, and look at, search and download what their apps sent in a web UI.

> Work in progress. Done: crash intake, PostgreSQL storage, health checks, Docker image.
> Coming: accounts with 2FA and passkeys, web UI, admin panel, log intake, alerts.

Licence: [AGPL-3.0](LICENSE). You may run and change it freely; if you offer a changed version to others over a
network, you have to publish your changes.

## Run it

```bash
cp .env.example .env          # fill in POSTGRES_PASSWORD, DATABASE_URL, SECRET_KEY, PUBLIC_URL
docker compose up -d          # Crashdesk on 127.0.0.1:8000 and PostgreSQL
docker compose exec crashdesk crashdesk create-admin you@example.org
docker compose exec crashdesk crashdesk create-app --name MyApp --slug myapp --marker MyApp --owner you@example.org
```

`create-app` prints the address the app sends its crash reports to. Apps only send to `https://`, so put a reverse
proxy with a certificate in front: `docker compose --profile caddy up -d` starts Caddy with the `Caddyfile`.

Images: `ghcr.io/tobias2888/crashdesk` with the tags `1.2.3`, `1.2`, `1` and `latest`. The compose file uses `:1`, so
`docker compose pull && docker compose up -d` brings updates without breaking changes. The database is updated at
every start.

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
