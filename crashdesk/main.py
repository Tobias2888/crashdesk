from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import text

from crashdesk import ingest, migrate
from crashdesk.config import Settings
from crashdesk.db import Database
from crashdesk.ratelimit import RateLimit


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    db = Database(settings.database_url)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        yield
        db.dispose()

    app = FastAPI(title="Crashdesk", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.settings = settings
    app.state.db = db
    app.state.crash_limit = RateLimit(ingest.CRASHES_PER_HOUR, 3600)
    app.include_router(ingest.router)

    @app.get("/health/live")
    @app.get("/health")
    def live() -> Response:
        """The process runs."""
        return Response(status_code=200)

    @app.get("/health/ready")
    async def ready(request: Request) -> Response:
        """The database can be reached and has every migration: ready for traffic."""

        def check() -> bool:
            try:
                with db.engine.connect() as connection:
                    connection.execute(text("SELECT 1"))
                return migrate.is_current(db.engine)
            except Exception:
                return False

        return Response(status_code=200 if await run_in_threadpool(check) else 503)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("X-Frame-Options", "DENY")
        return response

    return app
