import hmac
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response, status

from app.api import router
from app.core.cache import cache
from app.core.config import settings
from app.core.logging import configure_logging

# setup structured logging
configure_logging(settings.LOG_LEVEL)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    await cache.connect()
    yield
    await cache.close()


app = FastAPI(
    title="Dependency Preflight API",
    summary="secure dependencies checkpoint for AI coding agents and CI pipelines.",
    description=(
        "the checkpoint to analyze risks of installing third-party package dependencies. "
        "detects typosquatting, yanked releases, deprecation, licenses, and vulnerabilities."
    ),
    version="1.0.0",
    contact={"name": "Dependency Guard Support"},
    license_info={"name": "MIT"},
    lifespan=lifespan,
)


@app.middleware("http")
async def origin_protection(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    public_paths = {"/health", "/ready", "/docs", "/redoc", "/openapi.json"}
    if settings.ENABLE_ORIGIN_PROTECTION and request.url.path not in public_paths:
        supplied = request.headers.get(settings.ORIGIN_HEADER, "")
        if not hmac.compare_digest(supplied, settings.ORIGIN_SECRET):
            from fastapi.responses import JSONResponse

            return JSONResponse(
                {"detail": "invalid or missing origin secret"},
                status_code=status.HTTP_403_FORBIDDEN,
            )
    return await call_next(request)


@app.get("/health", tags=["Operations"])
def health() -> dict[str, str]:
    return {"status": "healthy"}


@app.get("/ready", tags=["Operations"])
async def ready() -> dict[str, object]:
    redis_ready = await cache.ping()
    return {
        "status": "ready",
        "components": {
            "redis": "ready" if redis_ready else "optional-local-fallback",
        },
    }


app.include_router(router)
