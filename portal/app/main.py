"""eywa.chat Web Portal: Onboarding, /.well-known/matrix/client, and Live WhatsApp QR-Code API."""

from __future__ import annotations

from contextlib import asynccontextmanager
import hashlib
import hmac
import io
import logging
import os
from pathlib import Path
import re
import secrets
from typing import Any, Dict, Optional

import asyncpg
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import httpx
from itsdangerous import BadSignature, URLSafeTimedSerializer
import qrcode
import qrcode.image.svg

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("eywa_portal")

DB_URL = os.environ.get("PORTAL_DB_URL", "")
MATRIX_HOMESERVER_URL = os.environ.get(
    "MATRIX_HOMESERVER_URL", "http://matrix-synapse.eywa.svc.cluster.local:8008"
).rstrip("/")
MATRIX_PUBLIC_BASEURL = os.environ.get("MATRIX_PUBLIC_BASEURL", "https://matrix.eywa.chat").rstrip("/")
MATRIX_DOMAIN = os.environ.get("MATRIX_DOMAIN", "eywa.chat")
SYNAPSE_SHARED_SECRET = os.environ.get("SYNAPSE_REGISTRATION_SHARED_SECRET", "")
WHATSAPP_BRIDGE_URL = os.environ.get(
    "WHATSAPP_BRIDGE_URL", "http://mautrix-whatsapp.eywa.svc.cluster.local:29318"
).rstrip("/")
WHATSAPP_PROVISIONING_SECRET = os.environ.get("WHATSAPP_PROVISIONING_SECRET", "")
GUARDIAN_INTERNAL_URL = os.environ.get(
    "GUARDIAN_INTERNAL_URL", "http://eywa-guardian.eywa.svc.cluster.local:8081"
).rstrip("/")
SESSION_SECRET = os.environ.get("PORTAL_SESSION_SECRET", secrets.token_hex(32))
INVITE_CODES = {
    code.strip().upper()
    for code in os.environ.get("PORTAL_INVITE_CODES", "EYWA-BETA-2026").split(",")
    if code.strip()
}

serializer = URLSafeTimedSerializer(SESSION_SECRET, salt="eywa-session")
TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
DEV_PREVIEW = os.environ.get("DEV_PREVIEW", "").lower() in ("1", "true", "yes")

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS families (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    parent_user_id TEXT NOT NULL,
    child_user_id TEXT NOT NULL,
    child_name TEXT NOT NULL,
    child_age INTEGER NOT NULL DEFAULT 12,
    child_access_token TEXT NOT NULL,
    child_device_id TEXT NOT NULL,
    parent_alert_room_id TEXT DEFAULT '',
    whatsapp_connected BOOLEAN NOT NULL DEFAULT FALSE,
    feedback_opt_in BOOLEAN NOT NULL DEFAULT FALSE,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE families ADD COLUMN IF NOT EXISTS feedback_opt_in BOOLEAN NOT NULL DEFAULT FALSE;
CREATE TABLE IF NOT EXISTS portal_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS family_rooms (
    family_id TEXT NOT NULL REFERENCES families(id) ON DELETE CASCADE,
    room_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    bridge_network TEXT NOT NULL DEFAULT 'WhatsApp',
    is_group_chat BOOLEAN NOT NULL DEFAULT FALSE,
    is_trusted BOOLEAN NOT NULL DEFAULT FALSE,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (family_id, room_id)
);
"""

db_pool: Optional[asyncpg.Pool] = None


@asynccontextmanager
async def lifespan(_: FastAPI):
    global db_pool
    if DB_URL:
        db_pool = await asyncpg.create_pool(DB_URL, min_size=1, max_size=5)
        async with db_pool.acquire() as conn:
            await conn.execute(SCHEMA_SQL)
        logger.info("PostgreSQL Pool verbunden & Schema bereit.")
    yield
    if db_pool:
        await db_pool.close()


app = FastAPI(title="Eywa — Privacy-First Child Safety Messenger", lifespan=lifespan)
STATIC_DIR = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/favicon.ico", include_in_schema=False)
async def favicon_redirect():
    return FileResponse(str(STATIC_DIR / "favicon.svg"), media_type="image/svg+xml")


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200_000)
    return f"pbkdf2_sha256${salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt, expected_hex = stored.split("$", 2)
    except ValueError:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200_000)
    return hmac.compare_digest(dk.hex(), expected_hex)


def make_slug(name: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]", "", name.lower())[:12] or "familie"
    return f"{cleaned}_{secrets.token_hex(3)}"


def qr_to_svg(data: str) -> str:
    factory = qrcode.image.svg.SvgPathImage
    img = qrcode.make(data, image_factory=factory, box_size=8, border=2)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode("utf-8")


async def register_matrix_user(username: str, password: str, admin: bool = False) -> Dict[str, Any]:
    if not SYNAPSE_SHARED_SECRET:
        raise RuntimeError("SYNAPSE_REGISTRATION_SHARED_SECRET ist nicht konfiguriert.")
    async with httpx.AsyncClient(timeout=20.0) as client:
        nonce_resp = await client.get(f"{MATRIX_HOMESERVER_URL}/_synapse/admin/v1/register")
        nonce_resp.raise_for_status()
        nonce = nonce_resp.json()["nonce"]

        mac = hmac.new(key=SYNAPSE_SHARED_SECRET.encode("utf-8"), digestmod=hashlib.sha1)
        mac.update(nonce.encode("utf-8"))
        mac.update(b"\x00")
        mac.update(username.encode("utf-8"))
        mac.update(b"\x00")
        mac.update(password.encode("utf-8"))
        mac.update(b"\x00")
        mac.update(b"admin" if admin else b"notadmin")

        resp = await client.post(
            f"{MATRIX_HOMESERVER_URL}/_synapse/admin/v1/register",
            json={
                "nonce": nonce,
                "username": username,
                "password": password,
                "admin": admin,
                "mac": mac.hexdigest(),
            },
        )
        resp.raise_for_status()
        return resp.json()


async def get_synapse_admin_token() -> str:
    """Returns a cached Synapse admin access_token, registering @eywa-admin once if needed."""
    if not db_pool:
        raise RuntimeError("Datenbank nicht verfügbar.")
    row = await db_pool.fetchrow("SELECT value FROM portal_state WHERE key = 'synapse_admin_token'")
    if row and row["value"]:
        return row["value"]

    admin_pw = secrets.token_urlsafe(32)
    reg = await register_matrix_user("eywa-admin", admin_pw, admin=True)
    token = reg["access_token"]
    await db_pool.execute(
        """
        INSERT INTO portal_state (key, value) VALUES ('synapse_admin_token', $1)
        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
        """,
        token,
    )
    logger.info("Interner Synapse-Admin-Account @eywa-admin:%s erfolgreich initialisiert.", MATRIX_DOMAIN)
    return token


async def reset_matrix_password(user_id: str, new_password: str) -> None:
    """Resets a Matrix user's password via Synapse Admin API without logging out existing observer devices."""
    admin_token = await get_synapse_admin_token()
    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.post(
            f"{MATRIX_HOMESERVER_URL}/_synapse/admin/v1/reset_password/{user_id}",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"new_password": new_password, "logout_devices": False},
        )
        resp.raise_for_status()


async def login_matrix_observer(user_id: str, password: str) -> Dict[str, str]:
    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.post(
            f"{MATRIX_HOMESERVER_URL}/_matrix/client/v3/login",
            json={
                "type": "m.login.password",
                "identifier": {"type": "m.id.user", "user": user_id},
                "password": password,
                "initial_device_display_name": "Eywa Child Safety Observer",
            },
        )
        resp.raise_for_status()
        data = resp.json()
        return {"access_token": data["access_token"], "device_id": data["device_id"]}


async def get_current_family(request: Request) -> Optional[asyncpg.Record]:
    if not db_pool:
        return None
    cookie = request.cookies.get("eywa_session")
    if not cookie:
        return None
    try:
        payload = serializer.loads(cookie, max_age=60 * 60 * 24 * 14)
        family_id = payload.get("family_id")
    except BadSignature:
        return None
    if not family_id:
        return None
    return await db_pool.fetchrow(
        "SELECT * FROM families WHERE id = $1 AND is_active = TRUE",
        family_id,
    )


@app.get("/health")
async def health() -> Dict[str, str]:
    return {"status": "ok"}


@app.get("/.well-known/matrix/client")
async def well_known_matrix_client() -> JSONResponse:
    """Matrix Client Discovery endpoint required by Element X and other Matrix clients."""
    return JSONResponse(
        content={
            "m.homeserver": {"base_url": MATRIX_PUBLIC_BASEURL},
        },
        headers={
            "Access-Control-Allow-Origin": "*",
            "Cache-Control": "public, max-age=3600",
        },
    )


@app.get("/", response_class=HTMLResponse)
async def landing(request: Request):
    family = await get_current_family(request)
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={"family": family, "domain": MATRIX_DOMAIN},
    )


@app.get("/datenschutz", response_class=HTMLResponse)
async def privacy_page(request: Request):
    family = await get_current_family(request)
    return templates.TemplateResponse(
        request=request,
        name="datenschutz.html",
        context={"family": family, "domain": MATRIX_DOMAIN},
    )


@app.get("/impressum", response_class=HTMLResponse)
async def legal_page(request: Request):
    family = await get_current_family(request)
    return templates.TemplateResponse(
        request=request,
        name="impressum.html",
        context={"family": family, "domain": MATRIX_DOMAIN},
    )


@app.get("/haftungsausschluss", response_class=HTMLResponse)
async def disclaimer_page(request: Request):
    family = await get_current_family(request)
    return templates.TemplateResponse(
        request=request,
        name="haftungsausschluss.html",
        context={"family": family, "domain": MATRIX_DOMAIN},
    )


@app.get("/register", response_class=HTMLResponse)
async def register_form(request: Request):
    family = await get_current_family(request)
    if family:
        return RedirectResponse(url="/dashboard", status_code=303)
    return templates.TemplateResponse(
        request=request,
        name="register.html",
        context={"family": None, "error": None},
    )


@app.post("/register", response_class=HTMLResponse)
async def register_submit(
    request: Request,
    invite_code: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    child_name: str = Form(...),
    child_age: int = Form(12),
    consent_transparent: Optional[str] = Form(None),
    feedback_opt_in: Optional[str] = Form(None),
):
    if not db_pool:
        raise HTTPException(status_code=503, detail="Datenbank nicht verfügbar.")

    def _err(msg: str):
        return templates.TemplateResponse(
            request=request,
            name="register.html",
            context={"family": None, "error": msg},
            status_code=400,
        )

    if invite_code.strip().upper() not in INVITE_CODES:
        return _err("Ungültiger Invite-Code. Eywa befindet sich aktuell in der geschlossenen Beta.")

    if not consent_transparent:
        return _err("Bitte bestätige, dass du Erziehungsberechtigte/r bist und Eywa offen mit deinem Kind besprichst.")

    clean_email = email.strip().lower()
    if "@" not in clean_email or len(password) < 8:
        return _err("Bitte gib eine gültige E-Mail-Adresse und ein Passwort mit mindestens 8 Zeichen ein.")

    existing = await db_pool.fetchrow("SELECT id FROM families WHERE email = $1", clean_email)
    if existing:
        return _err("Für diese E-Mail-Adresse existiert bereits ein Konto. Bitte melde dich an.")

    slug = make_slug(child_name)
    parent_localpart = f"eltern_{slug}"
    child_localpart = f"kind_{slug}"
    parent_matrix_pw = secrets.token_urlsafe(12)
    child_matrix_pw = secrets.token_urlsafe(12)

    try:
        parent_reg = await register_matrix_user(parent_localpart, parent_matrix_pw)
        child_reg = await register_matrix_user(child_localpart, child_matrix_pw)
        observer_login = await login_matrix_observer(child_reg["user_id"], child_matrix_pw)
    except Exception as exc:  # noqa: BLE001
        logger.error("Fehler bei Matrix-Account-Erstellung: %s", exc)
        return _err(f"Matrix-Accounts konnten nicht angelegt werden: {exc}")

    family_id = f"fam_{slug}"
    await db_pool.execute(
        """
        INSERT INTO families (
            id, email, password_hash, parent_user_id, child_user_id,
            child_name, child_age, child_access_token, child_device_id,
            feedback_opt_in
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        """,
        family_id,
        clean_email,
        hash_password(password),
        parent_reg["user_id"],
        child_reg["user_id"],
        child_name.strip()[:40],
        max(6, min(18, int(child_age))),
        observer_login["access_token"],
        observer_login["device_id"],
        bool(feedback_opt_in),
    )

    # Store freshly created Matrix passwords in signed short-lived cookie so parent can copy them into Element X
    resp = RedirectResponse(url="/dashboard", status_code=303)
    resp.set_cookie(
        "eywa_session",
        serializer.dumps({"family_id": family_id}),
        httponly=True,
        samesite="lax",
        secure=True,
        max_age=60 * 60 * 24 * 14,
    )
    resp.set_cookie(
        "eywa_onboarding_pw",
        serializer.dumps({"parent_pw": parent_matrix_pw, "child_pw": child_matrix_pw}),
        httponly=True,
        samesite="lax",
        secure=True,
        max_age=60 * 30,  # 30 minutes
    )
    return resp


@app.get("/login", response_class=HTMLResponse)
async def login_form(request: Request):
    family = await get_current_family(request)
    if family:
        return RedirectResponse(url="/dashboard", status_code=303)
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"family": None, "error": None},
    )


@app.post("/login", response_class=HTMLResponse)
async def login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
):
    if not db_pool:
        raise HTTPException(status_code=503, detail="Datenbank nicht verfügbar.")

    row = await db_pool.fetchrow(
        "SELECT * FROM families WHERE email = $1 AND is_active = TRUE",
        email.strip().lower(),
    )
    if not row or not verify_password(password, row["password_hash"]):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"family": None, "error": "E-Mail oder Passwort ungültig."},
            status_code=401,
        )

    resp = RedirectResponse(url="/dashboard", status_code=303)
    resp.set_cookie(
        "eywa_session",
        serializer.dumps({"family_id": row["id"]}),
        httponly=True,
        samesite="lax",
        secure=True,
        max_age=60 * 60 * 24 * 14,
    )
    return resp


@app.post("/logout")
async def logout():
    resp = RedirectResponse(url="/", status_code=303)
    resp.delete_cookie("eywa_session")
    resp.delete_cookie("eywa_onboarding_pw")
    return resp


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    family = await get_current_family(request)
    onboarding_pws = None
    rooms = []
    if not family and DEV_PREVIEW:
        family = {
            "id": "fam_preview",
            "email": "eltern@beispiel.de",
            "parent_user_id": "@eltern_anna_a1b2:eywa.chat",
            "child_user_id": "@kind_anna_a1b2:eywa.chat",
            "child_name": "Anna",
            "child_age": 12,
            "whatsapp_connected": False,
        }
        onboarding_pws = {"parent_pw": "DemoEltern123!", "child_pw": "DemoKind456!"}
        rooms = [
            {"room_id": "!demo1", "display_name": "Mama", "bridge_network": "WhatsApp", "is_group_chat": False, "is_trusted": True},
            {"room_id": "!demo2", "display_name": "Klasse 6b", "bridge_network": "WhatsApp", "is_group_chat": True, "is_trusted": False},
            {"room_id": "!demo3", "display_name": "Ballett Di 16:00", "bridge_network": "WhatsApp", "is_group_chat": True, "is_trusted": False},
        ]
    elif not family:
        return RedirectResponse(url="/login", status_code=303)
    else:
        pw_cookie = request.cookies.get("eywa_onboarding_pw")
        if pw_cookie:
            try:
                onboarding_pws = serializer.loads(pw_cookie, max_age=60 * 30)
            except BadSignature:
                onboarding_pws = None
        if db_pool:
            rows = await db_pool.fetch(
                """
                SELECT room_id, display_name, bridge_network, is_group_chat, is_trusted
                FROM family_rooms
                WHERE family_id = $1
                ORDER BY is_trusted ASC, is_group_chat DESC, display_name ASC
                """,
                family["id"],
            )
            rooms = [dict(r) for r in rows]

    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "family": family,
            "domain": MATRIX_DOMAIN,
            "onboarding_pws": onboarding_pws,
            "rooms": rooms,
        },
    )


@app.post("/api/rooms/trust")
async def api_toggle_room_trust(request: Request) -> JSONResponse:
    """Marks or unmarks a room as trusted strictly for the logged-in family."""
    family = await get_current_family(request)
    if not family or not db_pool:
        raise HTTPException(status_code=401, detail="Nicht angemeldet.")

    body = await request.json()
    room_id = body.get("room_id", "")
    is_trusted = bool(body.get("is_trusted", False))
    if not room_id:
        raise HTTPException(status_code=400, detail="room_id fehlt.")

    await db_pool.execute(
        """
        UPDATE family_rooms
        SET is_trusted = $1
        WHERE family_id = $2 AND room_id = $3
        """,
        is_trusted,
        family["id"],
        room_id,
    )
    return JSONResponse(content={"ok": True, "room_id": room_id, "is_trusted": is_trusted})


@app.post("/api/rooms/summary")
async def api_room_summary(request: Request) -> JSONResponse:
    """Requests an anonymized group summary from eywa-guardian for a group belonging to this family."""
    family = await get_current_family(request)
    if not family or not db_pool:
        raise HTTPException(status_code=401, detail="Nicht angemeldet.")

    body = await request.json()
    room_id = body.get("room_id", "")
    if not room_id:
        raise HTTPException(status_code=400, detail="room_id fehlt.")

    # Strict tenant isolation & privacy check: only allow group chats belonging to this family!
    room_row = await db_pool.fetchrow(
        "SELECT display_name, is_group_chat FROM family_rooms WHERE family_id = $1 AND room_id = $2",
        family["id"],
        room_id,
    )
    if not room_row:
        raise HTTPException(status_code=404, detail="Raum nicht gefunden.")
    if not room_row["is_group_chat"]:
        return JSONResponse(
            status_code=200,
            content={
                "ok": False,
                "error": "Privatsphäre-Schutz: Zusammenfassungen sind nur für Gruppenchats freigeschaltet, nicht für 1:1 Direktchats.",
            },
        )

    try:
        async with httpx.AsyncClient(timeout=45.0) as client:
            resp = await client.post(
                f"{GUARDIAN_INTERNAL_URL}/internal/summary",
                headers={"Authorization": f"Bearer {SESSION_SECRET}"},
                json={"family_id": family["id"], "room_id": room_id, "limit": 40},
            )
            return JSONResponse(status_code=resp.status_code, content=resp.json())
    except Exception as exc:  # noqa: BLE001
        logger.error("Fehler beim Abrufen der Gruppen-Zusammenfassung vom Guardian: %s", exc)
        return JSONResponse(
            status_code=200,
            content={"ok": False, "error": "Der Guardian-Dienst antwortet gerade nicht. Bitte versuche es gleich erneut."},
        )


@app.post("/api/whatsapp/qr/start")
async def whatsapp_qr_start(request: Request) -> JSONResponse:
    """Starts a WhatsApp QR-Code login via mautrix-whatsapp Provisioning API v3."""
    family = await get_current_family(request)
    if not family:
        raise HTTPException(status_code=401, detail="Nicht angemeldet.")

    user_id = family["child_user_id"]
    headers = {"Authorization": f"Bearer {WHATSAPP_PROVISIONING_SECRET}"}
    async with httpx.AsyncClient(timeout=25.0) as client:
        resp = await client.post(
            f"{WHATSAPP_BRIDGE_URL}/_matrix/provision/v3/login/start/qr",
            params={"user_id": user_id},
            headers=headers,
        )
        if resp.status_code >= 400:
            logger.error("WhatsApp QR start error (%s): %s", resp.status_code, resp.text)
            return JSONResponse(
                status_code=502,
                content={"error": f"Bridge-Fehler ({resp.status_code}): {resp.text}"},
            )
        data = resp.json()

    qr_data = (data.get("display_and_wait") or {}).get("data")
    svg = qr_to_svg(qr_data) if qr_data else None
    return JSONResponse(
        content={
            "login_id": data.get("login_id"),
            "step_id": data.get("step_id"),
            "type": data.get("type"),
            "svg": svg,
        }
    )


@app.post("/api/whatsapp/qr/wait")
async def whatsapp_qr_wait(request: Request) -> JSONResponse:
    """Long-polls the next QR step (refresh or complete) from mautrix-whatsapp Provisioning API v3."""
    family = await get_current_family(request)
    if not family:
        raise HTTPException(status_code=401, detail="Nicht angemeldet.")

    body = await request.json()
    login_id = body.get("login_id", "")
    step_id = body.get("step_id", "")
    if not login_id or not step_id:
        raise HTTPException(status_code=400, detail="login_id und step_id erforderlich.")

    user_id = family["child_user_id"]
    headers = {"Authorization": f"Bearer {WHATSAPP_PROVISIONING_SECRET}"}
    try:
        async with httpx.AsyncClient(timeout=45.0) as client:
            resp = await client.post(
                f"{WHATSAPP_BRIDGE_URL}/_matrix/provision/v3/login/step/{login_id}/{step_id}/display_and_wait",
                params={"user_id": user_id},
                headers=headers,
            )
    except httpx.TimeoutException:
        return JSONResponse(content={"type": "paused"})
    except httpx.RequestError as exc:
        logger.warning("Bridge-Verbindungsfehler beim QR-Polling: %s", exc)
        return JSONResponse(content={"type": "paused"})

    if resp.status_code in (400, 404, 408, 410, 504):
        return JSONResponse(content={"type": "paused"})
    if resp.status_code >= 400:
        return JSONResponse(
            status_code=200,
            content={"type": "paused", "detail": resp.text},
        )
    data = resp.json()

    step_type = data.get("type")
    if step_type == "complete" and db_pool:
        await db_pool.execute(
            "UPDATE families SET whatsapp_connected = TRUE WHERE id = $1",
            family["id"],
        )

    qr_data = (data.get("display_and_wait") or {}).get("data")
    svg = qr_to_svg(qr_data) if qr_data else None
    return JSONResponse(
        content={
            "login_id": data.get("login_id", login_id),
            "step_id": data.get("step_id"),
            "type": step_type,
            "svg": svg,
        }
    )


@app.post("/account/reset-matrix-password")
async def reset_matrix_password_route(
    request: Request,
    target: str = Form(...),
):
    """Generates a new Matrix password for either the parent or child account."""
    family = await get_current_family(request)
    if not family:
        return RedirectResponse(url="/login", status_code=303)

    if target == "parent":
        user_id = family["parent_user_id"]
    elif target == "child":
        user_id = family["child_user_id"]
    else:
        raise HTTPException(status_code=400, detail="Ungültiges Zielkonto.")

    new_pw = secrets.token_urlsafe(12)
    try:
        await reset_matrix_password(user_id, new_pw)
    except Exception as exc:  # noqa: BLE001
        logger.error("Fehler beim Zurücksetzen des Matrix-Passworts für %s: %s", user_id, exc)
        raise HTTPException(status_code=502, detail=f"Passwort konnte nicht zurückgesetzt werden: {exc}")

    # Preserve the other password if still present in onboarding cookie
    existing_pws: Dict[str, str] = {}
    pw_cookie = request.cookies.get("eywa_onboarding_pw")
    if pw_cookie:
        try:
            existing_pws = serializer.loads(pw_cookie, max_age=60 * 30)
        except BadSignature:
            existing_pws = {}

    if target == "parent":
        existing_pws["parent_pw"] = new_pw
    else:
        existing_pws["child_pw"] = new_pw
    existing_pws["reset_notice"] = (
        f"Neues Passwort für {'deinen Eltern-Account' if target == 'parent' else family['child_name'] + 's Account'} wurde erstellt!"
    )

    resp = RedirectResponse(url="/dashboard", status_code=303)
    resp.set_cookie(
        "eywa_onboarding_pw",
        serializer.dumps(existing_pws),
        httponly=True,
        samesite="lax",
        secure=True,
        max_age=60 * 30,
    )
    return resp


@app.post("/account/delete")
async def delete_account(request: Request):
    """Deletes the family from the portal & logs out the WhatsApp bridge session."""
    family = await get_current_family(request)
    if not family or not db_pool:
        return RedirectResponse(url="/login", status_code=303)

    # Best-effort logout from mautrix-whatsapp Provisioning API
    try:
        headers = {"Authorization": f"Bearer {WHATSAPP_PROVISIONING_SECRET}"}
        async with httpx.AsyncClient(timeout=15.0) as client:
            logins_resp = await client.get(
                f"{WHATSAPP_BRIDGE_URL}/_matrix/provision/v3/logins",
                params={"user_id": family["child_user_id"]},
                headers=headers,
            )
            if logins_resp.status_code == 200:
                for login_id in logins_resp.json().get("login_ids", []):
                    await client.post(
                        f"{WHATSAPP_BRIDGE_URL}/_matrix/provision/v3/logout/{login_id}",
                        params={"user_id": family["child_user_id"]},
                        headers=headers,
                    )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Bridge-Logout beim Löschen übersprungen: %s", exc)

    # Remove family row (eywa-guardian automatically stops the FamilyObserver within 10s)
    await db_pool.execute("DELETE FROM families WHERE id = $1", family["id"])

    resp = RedirectResponse(url="/", status_code=303)
    resp.delete_cookie("eywa_session")
    resp.delete_cookie("eywa_onboarding_pw")
    return resp
