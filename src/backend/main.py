"""BankLink-PQ FastAPI app: serves the Bank A / Bank B dashboards and API.

Routes
  GET  /  /bank-a  /bank-b  /attack  /monitor -> dashboard (same SPA, role preselected by path)
  GET  /api/health
  GET  /api/probe            -> crypto capability probe
  GET  /api/directory        -> Bank A / Bank B public-key directory
  GET  /api/state            -> requests, offers, transfers, events (for polling)
  POST /api/request          -> Bank A: signed REQUEST
  POST /api/offer            -> Bank B: verified one-use OFFER
  POST /api/transfer         -> Bank A: hybrid-encrypted TRANSFER, Bank B RECEIPT
  POST /api/tamper/{scenario}-> Tamper Lab attacks (receiver must block)
  POST /api/attack/{scenario}-> Hacker Lab: sniff / decrypt / mitm / impersonate / replay
  POST /api/reset            -> fresh keys/state (demo only)
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from .crypto import probe_profile
from .service import BankLinkService, ProtocolError

app = FastAPI(title="BankLink-PQ", version="0.1.0")
service = BankLinkService()

_FRONTEND = Path(__file__).resolve().parent.parent / "frontend" / "index.html"


def _dashboard_html() -> str:
    try:
        return _FRONTEND.read_text(encoding="utf-8")
    except FileNotFoundError:  # pragma: no cover
        return "<h1>BankLink-PQ</h1><p>Frontend missing.</p>"


@app.get("/", response_class=HTMLResponse)
@app.get("/bank-a", response_class=HTMLResponse)
@app.get("/bank-b", response_class=HTMLResponse)
@app.get("/attack", response_class=HTMLResponse)
@app.get("/monitor", response_class=HTMLResponse)
def dashboard() -> str:
    return _dashboard_html()


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "service": "BankLink-PQ", "profile": "BLPQ-local-candidate-1"}


@app.get("/api/probe")
def probe() -> dict:
    return probe_profile()


@app.get("/api/directory")
def directory() -> dict:
    return {"banks": [service.bank_a.directory(), service.bank_b.directory()]}


@app.get("/api/state")
def state() -> dict:
    return service.state()


async def _json_body(request: Request) -> dict:
    try:
        body = await request.json()
    except Exception:
        return {}
    return body if isinstance(body, dict) else {}


def _guard(fn, *args):
    try:
        return fn(*args)
    except ProtocolError as exc:
        raise HTTPException(status_code=exc.status, detail={"code": exc.code, "message": exc.message})


@app.post("/api/request")
async def create_request(request: Request) -> dict:
    return _guard(service.create_request, await _json_body(request))


@app.post("/api/offer")
async def create_offer(request: Request) -> dict:
    return _guard(service.create_offer, await _json_body(request))


@app.post("/api/transfer")
async def create_transfer(request: Request) -> dict:
    return _guard(service.create_transfer, await _json_body(request))


@app.post("/api/tamper/{scenario}")
async def tamper(scenario: str) -> dict:
    return _guard(service.run_tamper, scenario)


@app.post("/api/attack/{scenario}")
async def attack(scenario: str) -> dict:
    return _guard(service.run_attack, scenario)


@app.post("/api/reset")
def reset() -> dict:
    return service.reset()
