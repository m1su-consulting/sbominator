from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from sbominator.api.routes import router as api_router
from sbominator.config import get_settings
from sbominator.deps import LoginRequired
from sbominator.web.routes import router as web_router


def create_app() -> FastAPI:
    app = FastAPI(title="SBOMinator", version="0.1.0", description="Developed by M1SU Consulting. Apache-2.0.")
    app.add_middleware(SessionMiddleware, secret_key=get_settings().secret_key,
                       session_cookie="sbominator_session", same_site="lax", https_only=False)
    app.mount("/static", StaticFiles(directory=Path(__file__).parent / "web" / "static"), name="static")
    app.include_router(api_router)
    app.include_router(web_router)

    @app.exception_handler(LoginRequired)
    async def _login_redirect(request: Request, exc: LoginRequired):
        return RedirectResponse(f"/login?next={request.url.path}", status_code=303)

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"ok": True}

    return app


app = create_app()
