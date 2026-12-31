"""Single-analyst loopback API. No auth boundary for shared deployments."""
import os
import sqlite3
from http.client import HTTPException as ClientError
from pathlib import Path
from threading import BoundedSemaphore

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import __version__
from .engine import replay, run
from .history import History
from .reports import explain, markdown
from .rules import load
from .schema import MAX_BYTES, Suite, decode
from .twin import PROFILES

WEB = Path(__file__).parent / "static"


async def body(request: Request):
    buf = bytearray()
    async for part in request.stream():
        if len(buf) + len(part) > MAX_BYTES:
            raise HTTPException(413, "Payload exceeds 2 MB")
        buf.extend(part)
    return decode(bytes(buf))


def create_app(db_path=None):
    app = FastAPI(title="The Missing Alert", version=__version__, docs_url=None, redoc_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])
    store = History(Path(db_path or os.getenv("TMA_DB", "data/runs.sqlite")))
    rules = load()
    model = os.getenv("TMA_MODEL", "").strip()
    ai_slot = BoundedSemaphore(1)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if request.method == "POST":
            origin = request.headers.get("origin")
            if (origin and origin != "http://" + request.headers.get("host", "")) or (
                    request.headers.get("x-tma") != "1"):
                return JSONResponse({"detail": "Use the local dashboard or X-TMA header"}, 403)
            if request.headers.get("content-type", "").split(";")[0].strip() != "application/json":
                return JSONResponse({"detail": "JSON body required"}, 415)
        response = await call_next(request)
        response.headers.update({
            "Content-Security-Policy": "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; "
                                       "object-src 'none'; form-action 'none'; img-src 'self' data:",
            "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store", "X-Frame-Options": "DENY",
        })
        return response

    @app.exception_handler(sqlite3.Error)
    async def db_error(request, exc):
        return JSONResponse({"detail": "Local history unavailable. Check storage and retry."}, 503)

    @app.get("/")
    def index():
        return FileResponse(WEB / "index.html")

    @app.get("/healthz")
    def health():
        store.latest()
        return {"status": "ok", "version": __version__, "rules": len(rules[0])}

    @app.get("/api/config")
    def config():
        return {"profiles": PROFILES, "ai": bool(model), "version": __version__}

    @app.get("/api/runs")
    def history():
        return store.latest()

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: str):
        result = store.get(run_id)
        if not result:
            raise HTTPException(404, "Unknown or expired run")
        return result

    @app.get("/api/runs/{run_id}/report")
    def download(run_id: str):
        result = get_run(run_id)
        return PlainTextResponse(markdown(result), headers={
            "Content-Disposition": f'attachment; filename="replay-{result["id"][:12]}.md"'})

    @app.post("/api/runs/{run_id}/explain")
    def assist(run_id: str):
        result = get_run(run_id)
        if not model:
            raise HTTPException(409, "Local model disabled")
        if not ai_slot.acquire(blocking=False):
            raise HTTPException(429, "Local model busy")
        try:
            return {"advice": explain(result, model)}
        except (ValueError, OSError, ClientError, RecursionError):
            raise HTTPException(503, "Local model unavailable. Rule-based findings are still available.") from None
        finally:
            ai_slot.release()

    def execute(payload):
        if set(payload) == {"profile"} and isinstance(payload["profile"], str):
            report = run(payload["profile"], rules)
        elif set(payload) in ({"cases"}, {"cases", "repair"}) and type(payload.get("repair", False)) is bool:
            report = replay(Suite.model_validate({"cases": payload["cases"]}),
                            repair=payload.get("repair", False), ruleset=rules)
        else:
            raise ValueError("Supply one profile or a cases array and optional repair flag")
        store.save(report)
        return report

    @app.post("/api/runs", status_code=201)
    async def start(request: Request):
        try:
            return await run_in_threadpool(execute, await body(request))
        except ValidationError as exc:
            err = exc.errors(include_input=False, include_url=False)[0]
            loc = ".".join(str(k) if isinstance(k, int) or k in (
                "cases", "events", "rule", "fields", "timestamp", "received", "expected",
                "expected_events", "siem_alert", "id", "uid", "source") else "field" for k in err["loc"])
            raise HTTPException(422, f"Invalid suite at {loc or 'root'} ({err['type']})") from None
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

    app.mount("/static", StaticFiles(directory=WEB), name="static")
    return app
