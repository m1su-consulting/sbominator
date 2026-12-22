from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from sbominator import __version__
from sbominator.api.routes import router as api_router
from sbominator.config import get_settings
from sbominator.deps import LoginRequired
from sbominator.web.routes import router as web_router


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Content-Security-Policy": (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
    ),
}
DOCS_CSP = "default-src 'self' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net"


@asynccontextmanager
async def _lifespan(app: FastAPI):
    settings = get_settings()
    stop = None
    if app.state.with_worker and settings.embedded_worker and settings.ingest == "queue":
        from sbominator.worker import start_thread

        stop = start_thread()
    yield
    if stop is not None:
        stop.set()


def create_app(parts: str = "all") -> FastAPI:
    """parts: "all" (API and UI in one process), "api" (only /api) or "web" (only the UI).

    Run the parts separately for performance, e.g. ``uvicorn --factory sbominator.main:create_api_app``
    and ``uvicorn --factory sbominator.main:create_web_app`` behind a proxy that sends /api to the first.
    """
    settings = get_settings()
    settings.validate_for_startup()
    with_api, with_web = parts in ("all", "api"), parts in ("all", "web")
    app = FastAPI(title="SBOMinator", version=__version__, description="Developed by M1SU Consulting. Apache-2.0.",
                  lifespan=_lifespan, docs_url="/docs" if with_api else None,
                  redoc_url="/redoc" if with_api else None, openapi_url="/openapi.json" if with_api else None)
    # the API never starts its own worker when it runs separately; the web part does not need one
    app.state.with_worker = parts == "all"
    app.add_middleware(SessionMiddleware, secret_key=settings.secret_key, session_cookie="sbominator_session",
                       same_site="lax", https_only=settings.secure_cookies,
                       max_age=settings.session_max_age_seconds)

    @app.middleware("http")
    async def _security_headers(request: Request, call_next):
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        if request.url.path in ("/docs", "/redoc"):
            response.headers["Content-Security-Policy"] = DOCS_CSP
        if settings.secure_cookies:
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        if request.url.path.startswith("/static/"):
            response.headers.setdefault("Cache-Control", "public, max-age=86400")  # links carry ?v=<hash of the files>
        else:
            response.headers.setdefault("Cache-Control", "no-store")
        return response
    if with_api and settings.metrics_enabled:
        _add_metrics(app, settings)
    if with_web:
        app.mount("/static", StaticFiles(directory=Path(__file__).parent / "web" / "static"), name="static")
    if with_api:
        app.include_router(api_router)
    if with_web:
        app.include_router(web_router)

    @app.exception_handler(LoginRequired)
    async def _login_redirect(request: Request, exc: LoginRequired):
        return RedirectResponse(f"/login?next={request.url.path}", status_code=303)

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"ok": True, "version": __version__}

    return app


def _add_metrics(app: FastAPI, settings) -> None:
    """/metrics in Prometheus format, and timing of every API request (NFR-14)."""
    import hmac

    from fastapi import HTTPException
    from fastapi.responses import Response

    from sbominator import metrics

    @app.middleware("http")
    async def _measure(request: Request, call_next):
        if not request.url.path.startswith("/api/"):
            return await call_next(request)
        start = metrics.clock()
        status = 500
        try:
            response = await call_next(request)
            status = response.status_code
            return response
        finally:
            route = request.scope.get("route")
            metrics.observe(request.method, getattr(route, "path", "unmatched"), status, metrics.clock() - start)

    @app.get("/metrics", include_in_schema=False)
    def prometheus(request: Request):
        if settings.metrics_token:
            sent = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
            if not hmac.compare_digest(sent.encode(), settings.metrics_token.encode()):
                raise HTTPException(401, "Send the metrics token as a bearer token")
        body, content_type = metrics.render()
        return Response(body, media_type=content_type)


def create_api_app() -> FastAPI:
    return create_app("api")


def create_web_app() -> FastAPI:
    return create_app("web")


app = create_app()
