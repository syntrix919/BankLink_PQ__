"""BankLink-PQ FastAPI app: serves the three dashboards and the API.

Separate websites, one per role — each page contains only its own UI:
  GET  /bank-a   Bank A sender      (username bank-a, PIN 1111)
  GET  /bank-b   Bank B receiver    (username bank-b, PIN 2222)
  GET  /monitor  Security Monitor   (username monitor, PIN 7777, judge screen)
  GET  /  + /login  Sign-in page (role + username + PIN). No dashboard is
                    served before sign-in; after sign-in each role can only
                    reach its own dashboard (server-side gate + cookie).

There is no in-built hacking/simulation system: security testing is done
genuinely from outside by the standalone External Security Tester
(external_tester/), which marks its requests with X-BankLink-Tester: 1 so
the server records them with their real source IP for the Monitor.

Security model (demo-grade, server-enforced):
  - POST /api/login {role, username, pin} -> expiring bearer token
    (X-Session-Token header for API/tester clients; HttpOnly bl_session
    cookie for browsers, which the page routes are gated with).
    PINs/usernames come from env with demo defaults
    (refused in staging/production strict mode — see BANKLINK_ENV).
  - Role authorization: bank-a only REQUEST/TRANSFER, bank-b only OFFER,
    monitor only RESET; STATE needs any token.
  - Login rate limit: 5 failed attempts / IP / minute -> 429.
  - Security headers on every response; 1 MB request-body limit;
    Cache-Control: no-store on API responses; generic 500s (no stack leaks).

API
  GET  /api/health            public
  GET  /api/probe             public (capability booleans only)
  POST /api/login             public (rate-limited)
  POST /api/logout            any valid token
  GET  /api/directory         any valid token
  GET  /api/state             any valid token
  POST /api/request           bank-a
  POST /api/offer             bank-b
  POST /api/transfer          bank-a
  POST /api/reset             monitor
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from .crypto import probe_profile
from .service import BankLinkService, ProtocolError

app = FastAPI(title="BankLink-PQ", version="0.1.0")
service = BankLinkService()

_FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

# --------------------------------------------------------------------------
# Authentication (demo-grade, server-side)
# --------------------------------------------------------------------------
# Environment classification. In staging/production the demo defaults below
# are REFUSED: token secret and every PIN must come from the environment.
BANKLINK_ENV = os.environ.get("BANKLINK_ENV", "development").strip().lower()
_STRICT_ENV = BANKLINK_ENV in ("staging", "production")


def _required_env(name: str) -> str:
    value = os.environ.get(name, "")
    if _STRICT_ENV and not value:
        raise RuntimeError(
            f"{name} must be set when BANKLINK_ENV={BANKLINK_ENV} "
            "(no development credential fallbacks in staging/production)")
    return value


ROLE_PINS = {
    "bank-a": _required_env("BANKLINK_BANK_A_PIN") or "1111",
    "bank-b": _required_env("BANKLINK_BANK_B_PIN") or "2222",
    "monitor": _required_env("BANKLINK_MONITOR_PIN") or "7777",
}
# Expected login username per role (each website is locked to its role).
# Login pages show an editable Username field prefilled with these values;
# the server validates the submitted username against this mapping.
ROLE_USERNAMES = {
    "bank-a": os.environ.get("BANKLINK_BANK_A_USERNAME", "").strip() or "bank-a",
    "bank-b": os.environ.get("BANKLINK_BANK_B_USERNAME", "").strip() or "bank-b",
    "monitor": os.environ.get("BANKLINK_MONITOR_USERNAME", "").strip() or "monitor",
}


def _normalize_username(value: str) -> str:
    """Forgive typing variants: 'Bank A', 'bank_a', 'BANK-A', ' bank-a ' all
    mean the same account. Canonical form: lowercase, spaces/underscores
    become hyphens, repeated hyphens collapsed, trimmed."""
    out = value.strip().lower().replace("_", "-").replace(" ", "-")
    while "--" in out:
        out = out.replace("--", "-")
    return out.strip("-")
# Long-lived tokens persisted browser-side (localStorage): signing in once
# keeps the laptop signed in for the whole demo day — no surprise logouts.
SESSION_TTL_SECONDS = 12 * 3600
LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW_SECONDS = 60

# Stateless HMAC-signed tokens: ANY serverless instance can verify them,
# so a login never "disappears" when Vercel routes the next request to a
# different (cold) instance. Secret via env on Vercel
# (BANKLINK_TOKEN_SECRET); the fallback is a demo-only default.
TOKEN_SECRET = _required_env("BANKLINK_TOKEN_SECRET") or "banklink-pq-demo-secret-change-in-production"
if not os.environ.get("BANKLINK_TOKEN_SECRET"):
    import sys as _sys
    print("WARNING: BANKLINK_TOKEN_SECRET unset — using the INSECURE demo fallback "
          "secret (development only; set a long random secret for staging/production).",
          file=_sys.stderr)
REVOKED: dict[str, float] = {}          # token -> expiry (logout denylist, best-effort)
LOGIN_FAILURES: dict[str, list[float]] = {}  # ip -> [timestamps]
RATE_BUCKETS: dict[str, list[float]] = {}    # "bucket:ip" -> [timestamps]


def _issue_token(role: str) -> str:
    exp = int(time.time()) + SESSION_TTL_SECONDS
    payload = f"{role}.{exp}.{secrets.token_hex(8)}"
    sig = hmac.new(TOKEN_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    body = base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=")
    return f"{body}.{sig}"


def _verify_token(token: str) -> str | None:
    now = time.time()
    for tok in [t for t, e in REVOKED.items() if e < now]:
        del REVOKED[tok]
    if not token or token in REVOKED or "." not in token:
        return None
    body, sig = token.rsplit(".", 1)
    try:
        payload = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode()
    except Exception:
        return None
    expected = hmac.new(TOKEN_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    parts = payload.split(".")
    if len(parts) != 3:
        return None
    role, exp_s, _nonce = parts
    try:
        exp = int(exp_s)
    except ValueError:
        return None
    if role not in ROLE_PINS or exp < now:
        return None
    return role




def _role_for_token(request: Request) -> str | None:
    token = (request.headers.get("x-session-token", "")
             or request.cookies.get("bl_session", ""))
    return _verify_token(token)


def _require(request: Request, *roles: str) -> str:
    role = _role_for_token(request)
    if role is None:
        raise HTTPException(status_code=401,
                            detail={"code": "unauthorized", "message": "Login required"})
    if roles and role not in roles:
        raise HTTPException(status_code=403,
                            detail={"code": "forbidden", "message": f"Role '{role}' cannot do this"})
    return role


ROLE_HOME = {"bank-a": "/bank-a", "bank-b": "/bank-b", "monitor": "/monitor"}


def _gate(request: Request, role: str):
    """Page-level access control: no dashboard HTML is served before sign-in,
    and a signed-in user can only ever reach their own dashboard."""
    actual = _role_for_token(request)
    if actual is None:
        return RedirectResponse("/", status_code=302)
    if actual != role:
        return RedirectResponse(ROLE_HOME[actual], status_code=302)
    return None


# --------------------------------------------------------------------------
# Middleware: security headers, body-size limit, no-store on API
# --------------------------------------------------------------------------
MAX_BODY_BYTES = 1_000_000  # 1 MB


def _apply_security_headers(request: Request, response: Response) -> Response:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    )
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    if (request.url.scheme == "https"
            or request.headers.get("x-forwarded-proto", "") == "https"):
        # HSTS is only honoured/sent over HTTPS (local HTTP dev unaffected).
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


def _prune_login_failures(now: float) -> None:
    """Drop stale IP entries so LOGIN_FAILURES stays bounded."""
    stale = [
        ip for ip, ts_list in LOGIN_FAILURES.items()
        if not ts_list or now - ts_list[-1] >= LOGIN_WINDOW_SECONDS
    ]
    for ip in stale:
        LOGIN_FAILURES.pop(ip, None)


def _compare_text(a: str, b: str) -> bool:
    """Constant-time UTF-8 safe comparison (hmac.compare_digest rejects non-ASCII str)."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    length = request.headers.get("content-length", "")
    if length.isdigit() and int(length) > MAX_BODY_BYTES:
        resp = JSONResponse(status_code=413,
                            content={"detail": {"code": "payload_too_large",
                                                "message": "Request body too large"}})
        return _apply_security_headers(request, resp)
    # Enforce body-size limit even for chunked requests without Content-Length.
    if request.method in ("POST", "PUT", "PATCH") and not length.isdigit():
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > MAX_BODY_BYTES:
                resp = JSONResponse(
                    status_code=413,
                    content={"detail": {"code": "payload_too_large",
                                        "message": "Request body too large"}},
                )
                return _apply_security_headers(request, resp)
        request._body = bytes(body)
    if request.headers.get("x-banklink-tester") == "1":
        # The standalone External Security Tester marks its genuine requests
        # with this header; record source IP + operation for the Monitor
        # External Security Testing dashboard. Unmarked bank traffic is
        # never labelled as tester activity.
        service.note_tester_activity(
            request.client.host if request.client else "unknown",
            f"{request.method} {request.url.path}")
    response = await call_next(request)
    return _apply_security_headers(request, response)


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    # Never leak stack traces / internals to clients, and keep security headers.
    resp = JSONResponse(status_code=500,
                        content={"detail": {"code": "internal_error",
                                            "message": "Internal server error"}})
    return _apply_security_headers(request, resp)


# --------------------------------------------------------------------------
# Pages
# --------------------------------------------------------------------------
def _page(filename: str) -> str:
    try:
        return (_FRONTEND_DIR / filename).read_text(encoding="utf-8")
    except FileNotFoundError:  # pragma: no cover
        return "<h1>BankLink-PQ</h1><p>Page missing.</p>"


@app.get("/robots.txt")
def robots_txt(request: Request) -> Response:
    base = str(request.base_url).rstrip("/")
    return Response(media_type="text/plain", content=(
        "User-agent: *\nAllow: /\nDisallow: /api/\n"
        f"Sitemap: {base}/sitemap.xml\n"))


@app.get("/sitemap.xml")
def sitemap_xml(request: Request) -> Response:
    base = str(request.base_url).rstrip("/")
    return Response(media_type="application/xml", content=(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        f"<url><loc>{base}/</loc></url></urlset>\n"))


@app.get("/.well-known/security.txt")
def security_txt() -> Response:
    """RFC 9116 security contact file — a legitimate-operator signal."""
    return Response(media_type="text/plain", content=(
        "Contact: https://github.com/syntrix919/BankLink_PQ__/issues\n"
        "Project: BankLink-PQ — student demonstration prototype "
        "(synthetic data only, not a real bank)\n"
        "Preferred-Languages: en\n"
        "Expires: 2027-12-31T00:00:00Z\n"))


@app.get("/assets/app.css")
def app_css() -> Response:
    try:
        css = (_FRONTEND_DIR / "assets" / "app.css").read_text(encoding="utf-8")
    except FileNotFoundError:  # pragma: no cover
        css = ""
    resp = Response(content=css, media_type="text/css")
    resp.headers["Cache-Control"] = "public, max-age=3600"
    return resp


@app.get("/", response_class=HTMLResponse)
@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    """Sign-in page. Already signed in? Go straight to your own dashboard —
    there is no dashboard content on this page."""
    actual = _role_for_token(request)
    if actual is not None:
        return RedirectResponse(ROLE_HOME[actual], status_code=302)
    return _page("login.html")


@app.get("/monitor", response_class=HTMLResponse)
def monitor_page(request: Request):
    return _gate(request, "monitor") or _page("monitor.html")


@app.get("/bank-a", response_class=HTMLResponse)
def bank_a_page(request: Request):
    return _gate(request, "bank-a") or _page("bank_a.html")


@app.get("/bank-b", response_class=HTMLResponse)
def bank_b_page(request: Request):
    return _gate(request, "bank-b") or _page("bank_b.html")


# --------------------------------------------------------------------------
# Auth endpoints
# --------------------------------------------------------------------------
@app.post("/api/login")
async def login(request: Request) -> JSONResponse:
    ip = request.client.host if request.client else "unknown"
    now = time.time()
    _prune_login_failures(now)
    failures = [t for t in LOGIN_FAILURES.get(ip, []) if now - t < LOGIN_WINDOW_SECONDS]
    LOGIN_FAILURES[ip] = failures
    if len(failures) >= LOGIN_MAX_FAILURES:
        retry_after = max(1, int(LOGIN_WINDOW_SECONDS - (now - failures[0])))
        service.security_event("Login rate limited",
                               f"Rate limit hit from {ip} — retry after {retry_after}s",
                               source=ip, auth_result="FAILURE")
        raise HTTPException(
            status_code=429,
            detail={"code": "rate_limited",
                    "message": "Too many failed login attempts — wait a minute"},
            headers={"Retry-After": str(retry_after)},
        )
    body = await _json_body(request, required=True)
    role = body.get("role")
    pin = body.get("pin")
    username_present = "username" in body
    username = body.get("username")
    expected = ROLE_PINS.get(role) if isinstance(role, str) else None
    expected_user = ROLE_USERNAMES.get(role) if isinstance(role, str) else None
    # Username is always sent by the login pages/External Tester and must
    # match the role's account. Omitted username keeps backward compatibility
    # for API clients, while explicit null/non-string/wrong username is rejected.
    user_ok = (not username_present) or (
        isinstance(username, str)
        and expected_user is not None
        and _compare_text(
            _normalize_username(username),
            _normalize_username(expected_user),
        )
    )
    pin_ok = isinstance(pin, str) and expected is not None and _compare_text(pin, expected)
    if expected is None or not user_ok or not pin_ok:
        failures.append(now)
        service.security_event("Failed login attempt",
                               f"Role '{role}' from {ip} — invalid credentials",
                               source=ip, auth_result="FAILURE")
        raise HTTPException(status_code=401,
                            detail={"code": "invalid_pin", "message": "Invalid username, role or PIN"})
    LOGIN_FAILURES.pop(ip, None)
    token = _issue_token(role)
    service.security_event("Login successful", f"Role '{role}' logged in from {ip}",
                           source=ip, auth_result="SUCCESS")
    # Browsers get the same token as an HttpOnly cookie: page routes are
    # gated server-side with it, so no dashboard is served before sign-in.
    # API/tester clients may keep using the token in the JSON body/header.
    resp = JSONResponse({"token": token, "role": role, "username": expected_user,
                         "expires_in": SESSION_TTL_SECONDS})
    secure = (request.url.scheme == "https"
              or request.headers.get("x-forwarded-proto", "") == "https")
    resp.set_cookie("bl_session", token, max_age=SESSION_TTL_SECONDS, path="/",
                    httponly=True, samesite="lax", secure=secure)
    return resp


@app.post("/api/logout")
async def logout(request: Request) -> JSONResponse:
    _require(request)
    header_tok = request.headers.get("x-session-token", "")
    cookie_tok = request.cookies.get("bl_session", "")
    exp = time.time() + SESSION_TTL_SECONDS
    if header_tok:
        REVOKED[header_tok] = exp
    if cookie_tok and (not header_tok or header_tok == cookie_tok):
        REVOKED[cookie_tok] = exp
    resp = JSONResponse({"status": "logged_out"})
    if cookie_tok and (not header_tok or header_tok == cookie_tok):
        resp.delete_cookie("bl_session", path="/")
    return resp


@app.get("/api/session")
def session_info(request: Request) -> dict:
    """Who is signed in (browser cookie or API token)? 401 if nobody."""
    return {"role": _require(request)}


# --------------------------------------------------------------------------
# Public endpoints
# --------------------------------------------------------------------------
@app.get("/api/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/api/probe")
def probe() -> dict:
    return probe_profile()


# --------------------------------------------------------------------------
# Authenticated endpoints
# --------------------------------------------------------------------------
@app.get("/api/directory")
def directory(request: Request) -> dict:
    _require(request)
    return {"banks": [service.bank_a.directory(), service.bank_b.directory()]}


@app.get("/api/state")
def state(request: Request) -> dict:
    role = _require(request)
    # Only Bank B receives decrypted plaintext documents; Monitor and Bank A
    # only see ciphertext metadata, hashes, and signatures.
    return service.state(include_plaintext=(role == "bank-b"))


async def _json_body(request: Request, *, required: bool = False) -> dict:
    raw = await request.body()
    if not raw or not raw.strip():
        if required:
            raise HTTPException(status_code=400,
                                detail={"code": "invalid_json",
                                        "message": "Request body must be a JSON object"})
        return {}
    try:
        body = json.loads(raw)
    except Exception:
        raise HTTPException(status_code=400,
                            detail={"code": "invalid_json",
                                    "message": "Request body is not valid JSON"})
    if not isinstance(body, dict):
        raise HTTPException(status_code=400,
                            detail={"code": "invalid_json",
                                    "message": "Request body must be a JSON object"})
    return body


def _guard(fn, *args):
    try:
        return fn(*args)
    except ProtocolError as exc:
        raise HTTPException(status_code=exc.status, detail={"code": exc.code, "message": exc.message})


@app.post("/api/request")
async def create_request(request: Request) -> dict:
    _require(request, "bank-a")
    return _guard(service.create_request, await _json_body(request))


@app.post("/api/offer")
async def create_offer(request: Request) -> dict:
    _require(request, "bank-b")
    return _guard(service.create_offer, await _json_body(request))


@app.post("/api/transfer")
async def create_transfer(request: Request) -> dict:
    _require(request, "bank-a")
    return _guard(service.create_transfer, await _json_body(request))


@app.post("/api/reset")
def reset(request: Request) -> dict:
    _require(request, "monitor")
    return service.reset()
