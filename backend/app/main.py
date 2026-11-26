"""
ZORBOX - Malware Analysis Platform
Main application entrypoint: creates the FastAPI app and wires up all routers.
"""
import os
import time
import logging
import platform
import socket

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings

# Prometheus metrics
from prometheus_client import (
    Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST,
)

ANALYSIS_REQUESTS_TOTAL = Counter(
    "zorbox_analysis_requests_total",
    "Total analysis requests received",
    ["file_type"],
)
ANALYSIS_DURATION_SECONDS = Histogram(
    "zorbox_analysis_duration_seconds",
    "Time spent processing an analysis",
    buckets=[1, 5, 10, 30, 60, 120, 300],
)
ANALYSIS_QUEUE_DEPTH = Gauge(
    "zorbox_analysis_queue_depth",
    "Number of analyses currently in progress",
)
HTTP_REQUESTS_TOTAL = Counter(
    "zorbox_http_requests_total",
    "Total HTTP requests",
    ["method", "endpoint", "status"],
)
HTTP_REQUEST_DURATION = Histogram(
    "zorbox_http_request_duration_seconds",
    "HTTP request latency",
    buckets=[0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10],
)

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=getattr(logging, settings.LOG_LEVEL, logging.INFO),
    format=settings.LOG_FORMAT,
    datefmt=settings.LOG_DATE_FORMAT,
)
logger = logging.getLogger(__name__)

# Warn if optional auth libraries are missing
try:
    import jwt  # noqa: F401
except ImportError:
    logger.warning("PyJWT not installed — JWT auth will not work. Run: pip install PyJWT")

try:
    import bcrypt  # noqa: F401
except ImportError:
    logger.warning("bcrypt not installed — password hashing will not work. Run: pip install bcrypt")

# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------
app = FastAPI(
    title="ZORBOX - Malware Analysis Platform",
    version=settings.APP_VERSION,
    description="Professional malware analysis platform with AI-powered detection.",
)

# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------
# NOTE: CORS is wide-open for development. Restrict allow_origins in production.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=settings.CORS_ALLOW_CREDENTIALS,
    allow_methods=settings.CORS_ALLOW_METHODS,
    allow_headers=settings.CORS_ALLOW_HEADERS,
)

# ---------------------------------------------------------------------------
# Prometheus /metrics endpoint
# ---------------------------------------------------------------------------
@app.get("/metrics", include_in_schema=False)
async def metrics():
    """Expose Prometheus-compatible metrics."""
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

# ---------------------------------------------------------------------------
# Request-level metrics middleware
# ---------------------------------------------------------------------------
@app.middleware("http")
async def prometheus_middleware(request: Request, call_next):
    start = time.perf_counter()
    response = await call_next(request)
    duration = time.perf_counter() - start
    # Normalise path to avoid high-cardinality labels
    path = request.url.path.split("?")[0]
    HTTP_REQUESTS_TOTAL.labels(
        method=request.method, endpoint=path, status=response.status_code,
    ).inc()
    HTTP_REQUEST_DURATION.observe(duration)
    return response

# ---------------------------------------------------------------------------
# Routers
# ---------------------------------------------------------------------------
from app.api.routes import upload, analysis, pages, auth, chat, reviews, user  # noqa: E402

app.include_router(pages.router)
app.include_router(upload.router, prefix="/api", tags=["Upload"])
app.include_router(analysis.router, prefix="/api", tags=["Analysis"])
app.include_router(auth.router, prefix="/api/auth", tags=["Auth"])
app.include_router(chat.router, prefix="/api", tags=["Chat"])
app.include_router(reviews.router, prefix="/api", tags=["Reviews"])
app.include_router(user.router, prefix="/api/user", tags=["User"])

# AI router (optional — requires heavy dependencies)
try:
    from app.ai.ai_router import router as ai_router
    app.include_router(ai_router, prefix="/api", tags=["AI"])
    logger.info("AI router loaded successfully")
except Exception as exc:
    logger.warning(f"AI router not loaded: {exc}")

# ---------------------------------------------------------------------------
# Database initialisation
# ---------------------------------------------------------------------------
from app.core.database import init_db  # noqa: E402

init_db()
logger.info(f"Application started | PID:{os.getpid()} | Platform:{platform.system()}")

# ---------------------------------------------------------------------------
# Development entry-point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import uvicorn

    hostname = socket.gethostname()
    try:
        local_ip = socket.gethostbyname(hostname)
    except Exception:
        local_ip = "127.0.0.1"

    print("ZORBOX starting...")
    print(f"  Local:   http://localhost:8000")
    print(f"  Network: http://{local_ip}:8000")
    print(f"  Docs:    http://localhost:8000/docs")

    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=False, log_level="info")
