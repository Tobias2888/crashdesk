from concurrent.futures import Executor, ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from starlette.exceptions import HTTPException

from crashdesk import alerts, api, ingest, logs, maintenance, migrate
from crashdesk.config import Settings
from crashdesk.db import Database
from crashdesk.ratelimit import RateLimit
from crashdesk.security.mail import Mailer
from crashdesk.security.tokens import Keys
from crashdesk.web import account, admin, alertviews, apps, auth, logviews, problems
from crashdesk.web.core import Redirect, redirect, render

MINUTES = 60

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


@dataclass
class Limits:
    crash: RateLimit = field(default_factory=lambda: RateLimit(ingest.CRASHES_PER_HOUR, 60 * MINUTES))
    login_address: RateLimit = field(default_factory=lambda: RateLimit(30, 15 * MINUTES))
    login_account: RateLimit = field(default_factory=lambda: RateLimit(10, 15 * MINUTES))
    second_factor: RateLimit = field(default_factory=lambda: RateLimit(10, 15 * MINUTES))
    forgot: RateLimit = field(default_factory=lambda: RateLimit(5, 60 * MINUTES))
    register: RateLimit = field(default_factory=lambda: RateLimit(10, 60 * MINUTES))
    invites: RateLimit = field(default_factory=lambda: RateLimit(30, 60 * MINUTES))
    api: RateLimit = field(default_factory=lambda: RateLimit(600, 10 * MINUTES))
    log_sender: RateLimit = field(default_factory=lambda: RateLimit(120, 1 * MINUTES))
    log_files: RateLimit = field(default_factory=lambda: RateLimit(10, 60 * MINUTES))


def create_app(
    settings: Settings | None = None,
    mailer: Mailer | None = None,
    mail_queue: Executor | None = None,
    housekeeping: bool = True,
):
    settings = settings or Settings.from_env()
    db = Database(settings.database_url)
    queue = mail_queue or ThreadPoolExecutor(max_workers=2, thread_name_prefix="mail")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        housekeeper = maintenance.Housekeeper(db.engine) if housekeeping else None
        if housekeeper:
            housekeeper.start()
        yield
        if housekeeper:
            housekeeper.stop()
        queue.shutdown(wait=True)
        db.dispose()

    app = FastAPI(title="Crashdesk", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.settings = settings
    app.state.db = db
    app.state.keys = Keys(settings.secret_key)
    app.state.mailer = mailer or Mailer(settings)
    app.state.mail_queue = queue
    app.state.limits = Limits()
    app.state.crash_limit = app.state.limits.crash
    app.state.log_budget = logs.EntryBudget()
    app.state.alerts = alerts.Alerts(db, settings, app.state.keys, app.state.mailer, queue)
    app.state.after_logs = app.state.alerts.after_logs
    app.state.after_crash = app.state.alerts.after_crash
    app.mount("/static", StaticFiles(directory=Path(__file__).parent / "web" / "static"), name="static")
    for router in (
        ingest.router,
        api.router,
        auth.router,
        account.router,
        apps.router,
        problems.router,
        logviews.router,
        alertviews.router,
        admin.router,
    ):
        app.include_router(router)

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

    def is_machine(request: Request) -> bool:
        return request.url.path.startswith(("/api/", "/v1/")) or "application/json" in request.headers.get("accept", "")

    @app.exception_handler(Redirect)
    async def on_redirect(request: Request, error: Redirect):
        if is_machine(request):
            return JSONResponse({"error": "confirm", "redirect": error.url}, status_code=403)
        return redirect(error.url)

    @app.exception_handler(HTTPException)
    async def on_http_error(request: Request, error: HTTPException):
        if is_machine(request):
            return JSONResponse({"error": error.detail}, status_code=error.status_code, headers=error.headers)
        titles = {403: "Not allowed", 404: "Not found", 405: "Not allowed", 429: "Too many requests"}
        text_ = error.detail if isinstance(error.detail, str) and error.status_code != 404 else ""
        return render(request, "message.html", status_code=error.status_code,
                      title=titles.get(error.status_code, "Something went wrong"), text=text_)  # fmt: skip

    @app.exception_handler(RequestValidationError)
    async def on_invalid(request: Request, error: RequestValidationError):
        if is_machine(request):
            return JSONResponse({"error": "Invalid request"}, status_code=422)
        return render(request, "message.html", status_code=422, title="Invalid form",
                      text="Something in the form was missing or too long. Go back and try again.")  # fmt: skip

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Content-Security-Policy", CSP)
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if settings.public_url.startswith("https://"):
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        if not request.url.path.startswith("/static/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    return app
