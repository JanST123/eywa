"""eywa.chat Web Portal: Onboarding, /.well-known/matrix/client, and Live WhatsApp QR-Code API."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
import hashlib
import hmac
import html
import io
import logging
import os
from pathlib import Path
import re
import secrets
import smtplib
import ssl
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

SENTRY_DSN = os.environ.get("SENTRY_DSN", "").strip()
if SENTRY_DSN:
    try:
        import sentry_sdk
        from sentry_sdk.integrations.fastapi import FastApiIntegration
        from sentry_sdk.integrations.logging import LoggingIntegration

        sentry_sdk.init(
            dsn=SENTRY_DSN,
            environment=os.environ.get("SENTRY_ENVIRONMENT", "production"),
            release="eywa-portal",
            traces_sample_rate=0.0,
            integrations=[
                FastApiIntegration(),
                LoggingIntegration(level=logging.INFO, event_level=logging.ERROR),
            ],
        )
        sentry_sdk.set_tag("service", "eywa-portal")
        logger.info("Bugsink/Sentry Error-Reporting aktiviert (eywa-portal).")
    except Exception as exc:  # noqa: BLE001
        logger.warning("Sentry-Initialisierung übersprungen: %s", exc)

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
MAX_INVITES_PER_FAMILY = int(os.environ.get("MAX_INVITES_PER_FAMILY", "5"))
SMTP_HOST = os.environ.get("SMTP_HOST", "").strip()
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587") or "587")
SMTP_USER = os.environ.get("SMTP_USER", "").strip()
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
SMTP_FROM = os.environ.get("SMTP_FROM", "eywa! Jugendschutz <ey@eywa.chat>").strip()

serializer = URLSafeTimedSerializer(SESSION_SECRET, salt="eywa-session")
pw_reset_serializer = URLSafeTimedSerializer(SESSION_SECRET, salt="eywa-pw-reset")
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
    language TEXT NOT NULL DEFAULT 'de',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE families ADD COLUMN IF NOT EXISTS feedback_opt_in BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE families ADD COLUMN IF NOT EXISTS language TEXT NOT NULL DEFAULT 'de';
CREATE TABLE IF NOT EXISTS children (
    id TEXT PRIMARY KEY,
    family_id TEXT NOT NULL REFERENCES families(id) ON DELETE CASCADE,
    child_user_id TEXT NOT NULL,
    child_name TEXT NOT NULL,
    child_age INTEGER NOT NULL DEFAULT 12,
    child_access_token TEXT NOT NULL,
    child_device_id TEXT NOT NULL,
    parent_alert_room_id TEXT DEFAULT '',
    whatsapp_connected BOOLEAN NOT NULL DEFAULT FALSE,
    whatsapp_connected_at TIMESTAMPTZ,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE children ADD COLUMN IF NOT EXISTS whatsapp_connected_at TIMESTAMPTZ;
UPDATE children SET whatsapp_connected_at = created_at WHERE whatsapp_connected = TRUE AND whatsapp_connected_at IS NULL;
INSERT INTO children (
    id, family_id, child_user_id, child_name, child_age,
    child_access_token, child_device_id, parent_alert_room_id,
    whatsapp_connected, is_active, created_at
)
SELECT
    id, id, child_user_id, child_name, child_age,
    child_access_token, child_device_id, parent_alert_room_id,
    whatsapp_connected, is_active, created_at
FROM families
ON CONFLICT (id) DO NOTHING;
CREATE TABLE IF NOT EXISTS portal_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS family_rooms (
    family_id TEXT NOT NULL REFERENCES children(id) ON DELETE CASCADE,
    room_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    bridge_network TEXT NOT NULL DEFAULT 'WhatsApp',
    is_group_chat BOOLEAN NOT NULL DEFAULT FALSE,
    is_trusted BOOLEAN NOT NULL DEFAULT FALSE,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (family_id, room_id)
);
CREATE TABLE IF NOT EXISTS trusted_room_names (
    family_id TEXT NOT NULL REFERENCES children(id) ON DELETE CASCADE,
    display_name TEXT NOT NULL,
    is_group_chat BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (family_id, display_name, is_group_chat)
);
ALTER TABLE family_rooms DROP CONSTRAINT IF EXISTS family_rooms_family_id_fkey;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'family_rooms_child_id_fkey'
    ) THEN
        ALTER TABLE family_rooms
            ADD CONSTRAINT family_rooms_child_id_fkey
            FOREIGN KEY (family_id) REFERENCES children(id) ON DELETE CASCADE;
    END IF;
END $$;
CREATE TABLE IF NOT EXISTS invite_codes (
    code TEXT PRIMARY KEY,
    created_by_family_id TEXT REFERENCES families(id) ON DELETE SET NULL,
    recipient_email TEXT DEFAULT '',
    used_by_family_id TEXT REFERENCES families(id) ON DELETE SET NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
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


_PASSPHRASE_WORDS = (
    "adler", "ahorn", "alpen", "ampel", "anker", "apfel", "arena", "atlas",
    "bach", "ballon", "bambus", "banane", "beere", "berg", "biene", "birke",
    "birne", "blatt", "blitz", "blume", "boot", "brise", "buche", "burg",
    "dachs", "delfin", "distel", "donner", "drache", "duene", "eiche", "eichel",
    "elch", "ente", "erde", "eule", "falke", "farn", "feder", "feld",
    "fels", "feuer", "fichte", "fisch", "flocke", "fluss", "forelle", "frosch",
    "fuchs", "funke", "garten", "gecko", "gipfel", "glocke", "gold", "gras",
    "hafen", "hain", "hase", "heide", "herbst", "himmel", "hirsch", "honig",
    "igel", "insel", "jade", "jagd", "kabel", "kaktus", "kamel", "kanu",
    "karpfen", "kater", "katze", "kiefer", "kirsche", "klee", "klippe", "knopf",
    "koala", "komet", "koralle", "kranich", "kreide", "krone", "kugel", "kupfer",
    "lachs", "lampe", "laub", "lerche", "licht", "lilie", "linde", "lotus",
    "luchs", "luft", "mango", "marder", "marmor", "meise", "melone", "meteor",
    "minze", "mond", "moos", "morgen", "muschel", "nebel", "nest", "norden",
    "nuss", "oase", "oliven", "opal", "orange", "otter", "palme", "panda",
    "pappel", "perle", "pfad", "pfeil", "pflaume", "pinie", "planet", "polar",
    "quarz", "quelle", "rakete", "regen", "reh", "reise", "riff", "robin",
    "rose", "rubin", "sand", "saphir", "schwan", "see", "segel", "seide",
    "silber", "sommer", "sonne", "spatz", "specht", "spiegel", "stern", "strand",
    "sturm", "sueden", "tanne", "taube", "teich", "tiger", "tulpe", "turm",
    "ufer", "ulme", "vogel", "vulkan", "wald", "walnuss", "wasser", "weide",
    "welle", "westen", "wiese", "wind", "winter", "wolf", "wolke", "wurzel",
    "zebra", "zeder", "zitrone", "zweig",
)


def generate_friendly_password() -> str:
    """Generate an easy-to-type mobile passphrase like 'sonne-rakete-4821'."""
    w1 = secrets.choice(_PASSPHRASE_WORDS)
    w2 = secrets.choice(_PASSPHRASE_WORDS)
    while w2 == w1:
        w2 = secrets.choice(_PASSPHRASE_WORDS)
    digits = f"{secrets.randbelow(10000):04d}"
    return f"{w1}-{w2}-{digits}"


def generate_invite_code() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    p1 = "".join(secrets.choice(alphabet) for _ in range(4))
    p2 = "".join(secrets.choice(alphabet) for _ in range(4))
    return f"EYWA-{p1}-{p2}"


def send_invite_email_sync(to_email: str, code: str, invite_url: str, language: str = "de") -> None:
    if not (SMTP_HOST and SMTP_USER and SMTP_PASSWORD):
        raise RuntimeError("SMTP is not configured." if language == "en" else "SMTP ist nicht konfiguriert.")
    is_en = (language or "de").lower().startswith("en")
    msg = EmailMessage()
    msg["Subject"] = (
        "You've been invited to the eywa.chat Beta! 🛡️"
        if is_en
        else "Du wurdest zur eywa.chat Beta eingeladen! 🛡️"
    )
    msg["From"] = SMTP_FROM
    msg["To"] = to_email
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain="eywa.chat")

    if is_en:
        text_body = (
            f"Hello!\n\n"
            f"You have been personally invited to the free Beta of eywa.chat — "
            f"the privacy-first WhatsApp safety companion for kids (with optional Element X, "
            f"no WhatsApp Channels or spam calls, and AI alerts for cyberbullying or grooming).\n\n"
            f"Your personal one-time invite code: {code}\n"
            f"Sign up directly: {invite_url}\n\n"
            f"Best regards,\nThe eywa.chat Team\n"
        )
        html_body = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"></head>
<body style="margin:0;padding:24px 12px;background:#fff8fb;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#0e0e11;line-height:1.55;">
  <div style="max-width:580px;margin:0 auto;background:#ffffff;border:3px solid #0e0e11;border-radius:16px;padding:24px;box-shadow:5px 5px 0 #0e0e11;">
    <span style="display:inline-block;background:#ff2e93;color:#0e0e11;font-weight:900;font-size:18px;padding:4px 12px;border:2.5px solid #0e0e11;border-radius:10px;">eywa!</span>
    <span style="display:inline-block;margin-left:8px;background:#ff7a00;color:#0e0e11;font-weight:800;font-size:12px;padding:3px 10px;border:2px solid #0e0e11;border-radius:999px;">BETA INVITE</span>
    <h1 style="margin:14px 0 12px;font-size:21px;">You've been invited to eywa.chat!</h1>
    <p>With <strong>eywa!</strong>, kids stay connected to their WhatsApp class groups and friends — without WhatsApp Channels, unknown calls, and with privacy-first AI protection against cyberbullying or grooming.</p>
    <p style="background:#ffe0f0;border:2px solid #0e0e11;border-radius:10px;padding:12px;font-size:16px;text-align:center;">
      Your personal invite code:<br>
      <strong style="font-size:20px;letter-spacing:1px;">{html.escape(code)}</strong>
    </p>
    <div style="margin-top:18px;text-align:center;">
      <a href="{html.escape(invite_url)}" style="display:inline-block;background:#ff7a00;color:#0e0e11;text-decoration:none;font-weight:800;font-size:15px;padding:12px 20px;border:2.5px solid #0e0e11;border-radius:10px;">🚀 Start for free now</a>
    </div>
    <p style="margin-top:20px;font-size:12px;color:#6b7280;">More info &amp; open-source code: https://eywa.chat</p>
  </div>
</body></html>"""
    else:
        text_body = (
            f"Hallo!\n\n"
            f"Du wurdest persönlich zur kostenlosen Beta von eywa.chat eingeladen — "
            f"dem datenschutzfreundlichen WhatsApp-Schutz für Kinder (mit Element X, "
            f"ohne WhatsApp-Kanäle & Spam-Anrufe, und KI-Warnungen bei Mobbing oder Grooming).\n\n"
            f"Dein persönlicher Einmal-Invite-Code: {code}\n"
            f"Direkt registrieren: {invite_url}\n\n"
            f"Viele Grüße,\nDein eywa.chat Team\n"
        )
        html_body = f"""<!DOCTYPE html>
<html lang="de"><head><meta charset="utf-8"></head>
<body style="margin:0;padding:24px 12px;background:#fff8fb;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#0e0e11;line-height:1.55;">
  <div style="max-width:580px;margin:0 auto;background:#ffffff;border:3px solid #0e0e11;border-radius:16px;padding:24px;box-shadow:5px 5px 0 #0e0e11;">
    <span style="display:inline-block;background:#ff2e93;color:#0e0e11;font-weight:900;font-size:18px;padding:4px 12px;border:2.5px solid #0e0e11;border-radius:10px;">eywa!</span>
    <span style="display:inline-block;margin-left:8px;background:#ff7a00;color:#0e0e11;font-weight:800;font-size:12px;padding:3px 10px;border:2px solid #0e0e11;border-radius:999px;">BETA-EINLADUNG</span>
    <h1 style="margin:14px 0 12px;font-size:21px;">Du wurdest zu eywa.chat eingeladen!</h1>
    <p>Mit <strong>eywa!</strong> bleiben Kinder mit ihren WhatsApp-Klassengruppen und Freunden in Kontakt — ganz ohne WhatsApp-Kanäle, ohne unbekannte Anrufe und mit datenschutzfreundlichem KI-Schutz bei Mobbing oder Grooming.</p>
    <p style="background:#ffe0f0;border:2px solid #0e0e11;border-radius:10px;padding:12px;font-size:16px;text-align:center;">
      Dein persönlicher Invite-Code:<br>
      <strong style="font-size:20px;letter-spacing:1px;">{html.escape(code)}</strong>
    </p>
    <div style="margin-top:18px;text-align:center;">
      <a href="{html.escape(invite_url)}" style="display:inline-block;background:#ff7a00;color:#0e0e11;text-decoration:none;font-weight:800;font-size:15px;padding:12px 20px;border:2.5px solid #0e0e11;border-radius:10px;">🚀 Jetzt kostenlos starten</a>
    </div>
    <p style="margin-top:20px;font-size:12px;color:#6b7280;">Mehr Infos &amp; Open-Source-Code: https://eywa.chat</p>
  </div>
</body></html>"""
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    ctx = ssl.create_default_context()
    if SMTP_PORT == 465:
        with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, context=ctx, timeout=20) as server:
            server.login(SMTP_USER, SMTP_PASSWORD)
            server.send_message(msg)
    else:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20) as server:
            server.ehlo()
            server.starttls(context=ctx)
            server.ehlo()
            server.login(SMTP_USER, SMTP_PASSWORD)
            server.send_message(msg)


def send_password_reset_email_sync(to_email: str, reset_url: str, language: str = "de") -> None:
    if not (SMTP_HOST and SMTP_USER and SMTP_PASSWORD):
        raise RuntimeError("SMTP is not configured." if language == "en" else "SMTP ist nicht konfiguriert.")
    is_en = (language or "de").lower().startswith("en")
    msg = EmailMessage()
    msg["Subject"] = (
        "Reset your eywa.chat password 🔑"
        if is_en
        else "Passwort für eywa.chat zurücksetzen 🔑"
    )
    msg["From"] = SMTP_FROM
    msg["To"] = to_email
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain="eywa.chat")

    if is_en:
        text_body = (
            f"Hello!\n\n"
            f"You requested a password reset for your eywa.chat parent portal account.\n"
            f"Click the link below to set a new password (valid for 30 minutes):\n\n"
            f"{reset_url}\n\n"
            f"If you did not request this, you can safely ignore this email.\n\n"
            f"Best regards,\nThe eywa.chat Team\n"
        )
        html_body = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"></head>
<body style="margin:0;padding:24px 12px;background:#fff8fb;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#0e0e11;line-height:1.55;">
  <div style="max-width:580px;margin:0 auto;background:#ffffff;border:3px solid #0e0e11;border-radius:16px;padding:24px;box-shadow:5px 5px 0 #0e0e11;">
    <span style="display:inline-block;background:#ff2e93;color:#0e0e11;font-weight:900;font-size:18px;padding:4px 12px;border:2.5px solid #0e0e11;border-radius:10px;">eywa!</span>
    <h1 style="margin:14px 0 12px;font-size:21px;">Reset your password</h1>
    <p>You requested a new password for your <strong>eywa.chat</strong> parent dashboard. This link is valid for <strong>30 minutes</strong> and can only be used once:</p>
    <div style="margin:20px 0;text-align:center;">
      <a href="{html.escape(reset_url)}" style="display:inline-block;background:#ff7a00;color:#0e0e11;text-decoration:none;font-weight:800;font-size:15px;padding:12px 20px;border:2.5px solid #0e0e11;border-radius:10px;">🔑 Set new password</a>
    </div>
    <p style="font-size:13px;color:#6b7280;">If you didn't request this reset, you can safely ignore this email. Your existing password stays unchanged.</p>
  </div>
</body></html>"""
    else:
        text_body = (
            f"Hallo!\n\n"
            f"Du hast angefordert, das Passwort für dein eywa.chat Eltern-Konto zurückzusetzen.\n"
            f"Über folgenden Link kannst du ein neues Passwort vergeben (30 Minuten gültig):\n\n"
            f"{reset_url}\n\n"
            f"Falls du das nicht warst, kannst du diese E-Mail einfach ignorieren.\n\n"
            f"Viele Grüße,\nDein eywa.chat Team\n"
        )
        html_body = f"""<!DOCTYPE html>
<html lang="de"><head><meta charset="utf-8"></head>
<body style="margin:0;padding:24px 12px;background:#fff8fb;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#0e0e11;line-height:1.55;">
  <div style="max-width:580px;margin:0 auto;background:#ffffff;border:3px solid #0e0e11;border-radius:16px;padding:24px;box-shadow:5px 5px 0 #0e0e11;">
    <span style="display:inline-block;background:#ff2e93;color:#0e0e11;font-weight:900;font-size:18px;padding:4px 12px;border:2.5px solid #0e0e11;border-radius:10px;">eywa!</span>
    <h1 style="margin:14px 0 12px;font-size:21px;">Passwort zurücksetzen</h1>
    <p>Du hast ein neues Passwort für dein <strong>eywa.chat</strong> Eltern-Dashboard angefordert. Der Link ist <strong>30 Minuten</strong> gültig und nur einmal verwendbar:</p>
    <div style="margin:20px 0;text-align:center;">
      <a href="{html.escape(reset_url)}" style="display:inline-block;background:#ff7a00;color:#0e0e11;text-decoration:none;font-weight:800;font-size:15px;padding:12px 20px;border:2.5px solid #0e0e11;border-radius:10px;">🔑 Neues Passwort vergeben</a>
    </div>
    <p style="font-size:13px;color:#6b7280;">Falls du diese Anfrage nicht gestellt hast, kannst du diese E-Mail einfach ignorieren. Dein aktuelles Passwort bleibt unverändert.</p>
  </div>
</body></html>"""
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    ctx = ssl.create_default_context()
    if SMTP_PORT == 465:
        with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, context=ctx, timeout=20) as server:
            server.login(SMTP_USER, SMTP_PASSWORD)
            server.send_message(msg)
    else:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20) as server:
            server.ehlo()
            server.starttls(context=ctx)
            server.ehlo()
            server.login(SMTP_USER, SMTP_PASSWORD)
            server.send_message(msg)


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


async def set_device_display_name(access_token: str, device_id: str, display_name: str) -> None:
    """Sets the display name of an existing Matrix device so no extra login device is needed."""
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            await client.put(
                f"{MATRIX_HOMESERVER_URL}/_matrix/client/v3/devices/{device_id}",
                headers={"Authorization": f"Bearer {access_token}"},
                json={"display_name": display_name},
            )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Konnte Device-Name für %s nicht setzen: %s", device_id, exc)


async def logout_matrix_token(access_token: str) -> None:
    """Logs out an unused registration device token cleanly so the user has no stray empty device."""
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            await client.post(
                f"{MATRIX_HOMESERVER_URL}/_matrix/client/v3/logout",
                headers={"Authorization": f"Bearer {access_token}"},
                json={},
            )
    except Exception:  # noqa: BLE001
        pass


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


async def deactivate_matrix_user(user_id: str) -> None:
    """Best-effort deactivation and erasure of a Matrix user on Synapse via Admin API."""
    try:
        admin_token = await get_synapse_admin_token()
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(
                f"{MATRIX_HOMESERVER_URL}/_synapse/admin/v1/deactivate/{user_id}",
                headers={"Authorization": f"Bearer {admin_token}"},
                json={"erase": True},
            )
            if resp.status_code >= 400:
                logger.warning("Synapse-Deaktivierung für %s fehlgeschlagen (%s): %s", user_id, resp.status_code, resp.text)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Synapse-Deaktivierung für %s übersprungen: %s", user_id, exc)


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


def detect_language(request: Request) -> str:
    """Detects preferred UI language ('de' or 'en') from query param, cookie, or Accept-Language header."""
    q_lang = (request.query_params.get("lang") or "").strip().lower()
    if q_lang in ("de", "en"):
        return q_lang
    c_lang = (request.cookies.get("eywa_lang") or "").strip().lower()
    if c_lang in ("de", "en"):
        return c_lang
    accept = (request.headers.get("accept-language") or "").lower()
    if accept:
        # Parse weighted language tags in order of preference
        prefs = []
        for idx, part in enumerate(accept.split(",")):
            sub = part.strip().split(";")
            tag = sub[0].strip()
            q = 1.0
            for param in sub[1:]:
                if param.strip().startswith("q="):
                    try:
                        q = float(param.strip()[2:])
                    except ValueError:
                        q = 0.0
            prefs.append((-q, idx, tag))
        prefs.sort()
        for _, _, tag in prefs:
            if tag.startswith("de"):
                return "de"
            if tag.startswith("en"):
                return "en"
        # Non-German browser -> default to English
        return "en"
    return "de"


def render_page(
    request: Request,
    name: str,
    context: Dict[str, Any],
    status_code: int = 200,
) -> HTMLResponse:
    ctx = dict(context)
    ctx.setdefault("lang", detect_language(request))
    ctx.setdefault("domain", MATRIX_DOMAIN)
    return templates.TemplateResponse(request=request, name=name, context=ctx, status_code=status_code)


@app.get("/set-lang/{lang}")
async def set_language_cookie(request: Request, lang: str, next: str = "/"):
    clean_lang = "en" if lang.lower().startswith("en") else "de"
    # Prevent open redirects: allow only local relative paths
    target = next if (next.startswith("/") and not next.startswith("//")) else "/"
    resp = RedirectResponse(url=target, status_code=303)
    resp.set_cookie(
        "eywa_lang",
        clean_lang,
        max_age=60 * 60 * 24 * 365,
        samesite="lax",
        secure=True,
    )
    return resp


@app.post("/account/language")
async def update_account_language(
    request: Request,
    language: str = Form("de"),
    child_id: Optional[str] = Form(None),
):
    """Updates the saved Guardian notification & AI language for the logged-in family."""
    family = await get_current_family(request)
    if not family or not db_pool:
        return RedirectResponse(url="/login", status_code=303)
    clean_lang = "en" if language.lower().startswith("en") else "de"
    await db_pool.execute(
        "UPDATE families SET language = $1 WHERE id = $2",
        clean_lang,
        family["id"],
    )
    redirect_url = f"/dashboard?child={child_id}" if child_id else "/dashboard"
    resp = RedirectResponse(url=redirect_url, status_code=303)
    resp.set_cookie(
        "eywa_lang",
        clean_lang,
        max_age=60 * 60 * 24 * 365,
        samesite="lax",
        secure=True,
    )
    return resp


@app.get("/", response_class=HTMLResponse)
async def landing(request: Request):
    family = await get_current_family(request)
    return render_page(request, "index.html", {"family": family})


@app.get("/element-x", response_class=HTMLResponse)
async def element_x_comparison_page(request: Request):
    family = await get_current_family(request)
    return render_page(request, "element_x.html", {"family": family})


@app.get("/anleitung", response_class=HTMLResponse)
async def guide_page(request: Request):
    family = await get_current_family(request)
    return render_page(request, "anleitung.html", {"family": family})


@app.get("/datenschutz", response_class=HTMLResponse)
async def privacy_page(request: Request):
    family = await get_current_family(request)
    return render_page(request, "datenschutz.html", {"family": family})


@app.get("/impressum", response_class=HTMLResponse)
async def legal_page(request: Request):
    family = await get_current_family(request)
    return render_page(request, "impressum.html", {"family": family})


@app.get("/haftungsausschluss", response_class=HTMLResponse)
async def disclaimer_page(request: Request):
    family = await get_current_family(request)
    return render_page(request, "haftungsausschluss.html", {"family": family})


@app.get("/register", response_class=HTMLResponse)
async def register_form(request: Request, code: str = ""):
    family = await get_current_family(request)
    if family:
        return RedirectResponse(url="/dashboard", status_code=303)
    return render_page(
        request,
        "register.html",
        {"family": None, "error": None, "prefill_code": code.strip().upper()},
    )


@app.post("/register", response_class=HTMLResponse)
async def register_submit(
    request: Request,
    invite_code: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    child_name: str = Form(...),
    child_age: int = Form(12),
    language: str = Form("de"),
    consent_transparent: Optional[str] = Form(None),
    feedback_opt_in: Optional[str] = Form(None),
):
    if not db_pool:
        raise HTTPException(status_code=503, detail="Datenbank nicht verfügbar.")

    clean_lang = "en" if (language or "de").strip().lower().startswith("en") else "de"

    def _err(msg: str):
        return render_page(
            request,
            "register.html",
            {"family": None, "error": msg, "prefill_code": invite_code.strip().upper(), "lang": clean_lang},
            status_code=400,
        )

    clean_code = invite_code.strip().upper()
    is_master_code = clean_code in INVITE_CODES
    db_invite_row = None
    if not is_master_code:
        db_invite_row = await db_pool.fetchrow(
            "SELECT code FROM invite_codes WHERE code = $1 AND used_by_family_id IS NULL",
            clean_code,
        )
        if not db_invite_row:
            return _err("Ungültiger oder bereits eingelöster Invite-Code. Eywa befindet sich aktuell in der geschlossenen Beta.")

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
    parent_matrix_pw = generate_friendly_password()
    child_matrix_pw = generate_friendly_password()

    try:
        parent_reg = await register_matrix_user(parent_localpart, parent_matrix_pw)
        if parent_reg.get("access_token"):
            await logout_matrix_token(parent_reg["access_token"])
        child_reg = await register_matrix_user(child_localpart, child_matrix_pw)
        if child_reg.get("access_token") and child_reg.get("device_id"):
            await set_device_display_name(
                child_reg["access_token"],
                child_reg["device_id"],
                "Eywa Child Safety Observer",
            )
            observer_login = {
                "access_token": child_reg["access_token"],
                "device_id": child_reg["device_id"],
            }
        else:
            observer_login = await login_matrix_observer(child_reg["user_id"], child_matrix_pw)
    except Exception as exc:  # noqa: BLE001
        logger.error("Fehler bei Matrix-Account-Erstellung: %s", exc)
        return _err(f"Matrix-Accounts konnten nicht angelegt werden: {exc}")

    family_id = f"fam_{slug}"
    clean_child_name = child_name.strip()[:40]
    clean_child_age = max(6, min(18, int(child_age)))
    await db_pool.execute(
        """
        INSERT INTO families (
            id, email, password_hash, parent_user_id, child_user_id,
            child_name, child_age, child_access_token, child_device_id,
            feedback_opt_in, language
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        """,
        family_id,
        clean_email,
        hash_password(password),
        parent_reg["user_id"],
        child_reg["user_id"],
        clean_child_name,
        clean_child_age,
        observer_login["access_token"],
        observer_login["device_id"],
        bool(feedback_opt_in),
        clean_lang,
    )
    await db_pool.execute(
        """
        INSERT INTO children (
            id, family_id, child_user_id, child_name, child_age,
            child_access_token, child_device_id
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        """,
        family_id,
        family_id,
        child_reg["user_id"],
        clean_child_name,
        clean_child_age,
        observer_login["access_token"],
        observer_login["device_id"],
    )

    if db_invite_row:
        await db_pool.execute(
            "UPDATE invite_codes SET used_by_family_id = $1, used_at = NOW() WHERE code = $2",
            family_id,
            clean_code,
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
        "eywa_lang",
        clean_lang,
        max_age=60 * 60 * 24 * 365,
        samesite="lax",
        secure=True,
    )
    resp.set_cookie(
        "eywa_onboarding_pw",
        serializer.dumps({"parent_pw": parent_matrix_pw, "child_pws": {family_id: child_matrix_pw}}),
        httponly=True,
        samesite="lax",
        secure=True,
        max_age=60 * 30,  # 30 minutes
    )
    return resp


@app.get("/login", response_class=HTMLResponse)
async def login_form(request: Request, reset: Optional[str] = None):
    family = await get_current_family(request)
    if family:
        return RedirectResponse(url="/dashboard", status_code=303)
    return render_page(request, "login.html", {"family": None, "error": None, "reset_ok": reset == "1"})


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
        lang = detect_language(request)
        err_msg = "Invalid email or password." if lang == "en" else "E-Mail oder Passwort ungültig."
        return render_page(
            request,
            "login.html",
            {"family": None, "error": err_msg},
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


@app.get("/forgot-password", response_class=HTMLResponse)
async def forgot_password_form(request: Request):
    family = await get_current_family(request)
    if family:
        return RedirectResponse(url="/dashboard", status_code=303)
    return render_page(request, "forgot_password.html", {"family": None, "sent": False, "error": None})


@app.post("/forgot-password", response_class=HTMLResponse)
async def forgot_password_submit(request: Request, email: str = Form(...)):
    clean_email = email.strip().lower()
    lang = detect_language(request)
    if db_pool and "@" in clean_email:
        row = await db_pool.fetchrow(
            "SELECT id, email, password_hash, language FROM families WHERE email = $1 AND is_active = TRUE",
            clean_email,
        )
        if row:
            token = pw_reset_serializer.dumps({"fid": row["id"], "ph": (row["password_hash"] or "")[:16]})
            reset_url = f"https://{MATRIX_DOMAIN}/reset-password?token={token}"
            try:
                await asyncio.to_thread(
                    send_password_reset_email_sync,
                    row["email"],
                    reset_url,
                    row["language"] or lang,
                )
            except Exception as exc:  # noqa: BLE001
                logger.error("Fehler beim Senden der Passwort-Reset-E-Mail an %s: %s", clean_email, exc)
    # Always return generic success to avoid user enumeration
    return render_page(request, "forgot_password.html", {"family": None, "sent": True, "error": None})


async def _validate_reset_token(token: str) -> Optional[asyncpg.Record]:
    if not token or not db_pool:
        return None
    try:
        payload = pw_reset_serializer.loads(token, max_age=60 * 30)
        fid = payload.get("fid")
        ph = payload.get("ph")
    except BadSignature:
        return None
    if not fid or not ph:
        return None
    row = await db_pool.fetchrow(
        "SELECT id, email, password_hash FROM families WHERE id = $1 AND is_active = TRUE",
        fid,
    )
    if not row or (row["password_hash"] or "")[:16] != ph:
        return None
    return row


@app.get("/reset-password", response_class=HTMLResponse)
async def reset_password_form(request: Request, token: str = ""):
    lang = detect_language(request)
    row = await _validate_reset_token(token)
    if not row and not DEV_PREVIEW:
        err = (
            "This password reset link is invalid or has expired. Please request a new one."
            if lang == "en"
            else "Dieser Link zum Zurücksetzen ist ungültig oder abgelaufen. Bitte fordere einen neuen an."
        )
        return render_page(
            request,
            "reset_password.html",
            {"family": None, "token": "", "valid": False, "error": err},
            status_code=400,
        )
    return render_page(
        request,
        "reset_password.html",
        {"family": None, "token": token, "valid": True, "error": None},
    )


@app.post("/reset-password", response_class=HTMLResponse)
async def reset_password_submit(
    request: Request,
    token: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
):
    lang = detect_language(request)
    row = await _validate_reset_token(token)
    if not row:
        err = (
            "This password reset link is invalid or has expired. Please request a new one."
            if lang == "en"
            else "Dieser Link zum Zurücksetzen ist ungültig oder abgelaufen. Bitte fordere einen neuen an."
        )
        return render_page(
            request,
            "reset_password.html",
            {"family": None, "token": "", "valid": False, "error": err},
            status_code=400,
        )
    if len(new_password) < 8:
        err = (
            "Password must be at least 8 characters long."
            if lang == "en"
            else "Das Passwort muss mindestens 8 Zeichen lang sein."
        )
        return render_page(
            request,
            "reset_password.html",
            {"family": None, "token": token, "valid": True, "error": err},
            status_code=400,
        )
    if new_password != confirm_password:
        err = (
            "Passwords do not match."
            if lang == "en"
            else "Die beiden Passwörter stimmen nicht überein."
        )
        return render_page(
            request,
            "reset_password.html",
            {"family": None, "token": token, "valid": True, "error": err},
            status_code=400,
        )
    assert db_pool is not None
    await db_pool.execute(
        "UPDATE families SET password_hash = $1 WHERE id = $2",
        hash_password(new_password),
        row["id"],
    )
    return RedirectResponse(url="/login?reset=1", status_code=303)


@app.post("/account/change-password")
async def change_password_route(
    request: Request,
    current_password: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
    child_id: Optional[str] = Form(None),
):
    family = await get_current_family(request)
    if not family or not db_pool:
        return RedirectResponse(url="/login", status_code=303)
    base = f"/dashboard?child={child_id}&" if child_id else "/dashboard?"
    if not verify_password(current_password, family["password_hash"]):
        return RedirectResponse(url=base + "err=pw_wrong", status_code=303)
    if len(new_password) < 8:
        return RedirectResponse(url=base + "err=pw_short", status_code=303)
    if new_password != confirm_password:
        return RedirectResponse(url=base + "err=pw_mismatch", status_code=303)
    await db_pool.execute(
        "UPDATE families SET password_hash = $1 WHERE id = $2",
        hash_password(new_password),
        family["id"],
    )
    return RedirectResponse(url=base + "notice=pw_changed", status_code=303)


MAX_CHILDREN_PER_FAMILY = int(os.environ.get("PORTAL_MAX_CHILDREN", "6"))


async def get_family_children(family_id: str) -> List[Dict[str, Any]]:
    if not db_pool:
        return []
    rows = await db_pool.fetch(
        """
        SELECT id, family_id, child_user_id, child_name, child_age,
               whatsapp_connected, is_active, created_at
        FROM children
        WHERE family_id = $1 AND is_active = TRUE
        ORDER BY created_at ASC
        """,
        family_id,
    )
    return [dict(r) for r in rows]


async def resolve_child_for_family(family_id: str, child_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
    children = await get_family_children(family_id)
    if not children:
        return None
    if child_id:
        for c in children:
            if c["id"] == child_id:
                return c
        return None
    return children[0]


async def _logout_whatsapp_bridge(child_user_id: str) -> bool:
    """Best-effort logout from mautrix-whatsapp Provisioning API. Returns True if any login was logged out."""
    had_logins = False
    try:
        headers = {"Authorization": f"Bearer {WHATSAPP_PROVISIONING_SECRET}"}
        async with httpx.AsyncClient(timeout=15.0) as client:
            logins_resp = await client.get(
                f"{WHATSAPP_BRIDGE_URL}/_matrix/provision/v3/logins",
                params={"user_id": child_user_id},
                headers=headers,
            )
            if logins_resp.status_code == 200:
                for login_id in logins_resp.json().get("login_ids", []):
                    had_logins = True
                    await client.post(
                        f"{WHATSAPP_BRIDGE_URL}/_matrix/provision/v3/logout/{login_id}",
                        params={"user_id": child_user_id},
                        headers=headers,
                    )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Bridge-Logout für %s übersprungen: %s", child_user_id, exc)
    return had_logins


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(
    request: Request,
    child: Optional[str] = None,
    notice: Optional[str] = None,
    err: Optional[str] = None,
):
    family = await get_current_family(request)
    onboarding_pws = None
    children: List[Dict[str, Any]] = []
    active_child: Optional[Dict[str, Any]] = None
    rooms = []
    invites = []
    if not family and DEV_PREVIEW:
        family = {
            "id": "fam_preview",
            "email": "eltern@beispiel.de",
            "parent_user_id": "@eltern_anna_a1b2:eywa.chat",
        }
        children = [
            {
                "id": "fam_preview",
                "family_id": "fam_preview",
                "child_user_id": "@kind_anna_a1b2:eywa.chat",
                "child_name": "Anna",
                "child_age": 12,
                "whatsapp_connected": True,
            },
            {
                "id": "child_max_preview",
                "family_id": "fam_preview",
                "child_user_id": "@kind_max_c3d4:eywa.chat",
                "child_name": "Max",
                "child_age": 9,
                "whatsapp_connected": False,
            },
        ]
        active_child = next((c for c in children if c["id"] == child), children[0])
        onboarding_pws = {
            "parent_pw": "sonne-wolke-4821",
            "child_pws": {
                "fam_preview": "apfel-stern-7392",
                "child_max_preview": "fuchs-rakete-1940",
            },
        }
        rooms = [
            {"room_id": "!demo1", "display_name": "Mama", "bridge_network": "WhatsApp", "is_group_chat": False, "is_trusted": True},
            {"room_id": "!demo2", "display_name": "Klasse 6b", "bridge_network": "WhatsApp", "is_group_chat": True, "is_trusted": False},
            {"room_id": "!demo3", "display_name": "Ballett Di 16:00", "bridge_network": "WhatsApp", "is_group_chat": True, "is_trusted": False},
        ]
        invites = [
            {"code": "EYWA-7K4M-9P2X", "recipient_email": "freunde@beispiel.de", "used_by_family_id": None},
            {"code": "EYWA-3B8N-5Q1R", "recipient_email": "", "used_by_family_id": "fam_used"},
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
            children = await get_family_children(family["id"])
            if children:
                active_child = next((c for c in children if c["id"] == child), children[0])
            if active_child:
                rows = await db_pool.fetch(
                    """
                    SELECT room_id, display_name, bridge_network, is_group_chat, is_trusted
                    FROM family_rooms
                    WHERE family_id = $1
                    ORDER BY is_trusted ASC, is_group_chat DESC, display_name ASC
                    """,
                    active_child["id"],
                )
                rooms = [dict(r) for r in rows]
            inv_rows = await db_pool.fetch(
                """
                SELECT code, recipient_email, used_by_family_id, created_at
                FROM invite_codes
                WHERE created_by_family_id = $1
                ORDER BY created_at DESC
                """,
                family["id"],
            )
            invites = [dict(r) for r in inv_rows]

    active_child_pw = None
    if onboarding_pws and active_child:
        child_pws_map = onboarding_pws.get("child_pws") or {}
        active_child_pw = child_pws_map.get(active_child["id"])
        if not active_child_pw and active_child["id"] == family["id"]:
            active_child_pw = onboarding_pws.get("child_pw")

    invites_remaining = max(0, MAX_INVITES_PER_FAMILY - len(invites))

    verify_status: Dict[str, Any] = {
        "has_cross_signing": False,
        "observer_verified": False,
        "other_verified_devices": [],
    }
    if active_child and db_pool:
        try:
            async with httpx.AsyncClient(timeout=2.5) as client:
                vresp = await client.get(
                    f"{GUARDIAN_INTERNAL_URL}/internal/verify-status",
                    headers={"Authorization": f"Bearer {SESSION_SECRET}"},
                    params={"family_id": active_child["id"]},
                )
                if vresp.status_code == 200:
                    vdata = vresp.json()
                    if vdata.get("ok"):
                        verify_status = vdata
        except Exception:  # noqa: BLE001
            pass

    return render_page(
        request,
        "dashboard.html",
        {
            "family": family,
            "children": children,
            "active_child": active_child,
            "active_child_pw": active_child_pw,
            "can_add_child": len(children) < MAX_CHILDREN_PER_FAMILY,
            "max_children": MAX_CHILDREN_PER_FAMILY,
            "domain": MATRIX_DOMAIN,
            "onboarding_pws": onboarding_pws,
            "rooms": rooms,
            "invites": invites,
            "invites_remaining": invites_remaining,
            "max_invites": MAX_INVITES_PER_FAMILY,
            "smtp_enabled": bool(SMTP_HOST and SMTP_USER and SMTP_PASSWORD),
            "verify_status": verify_status,
            "notice": notice,
            "err": err,
        },
    )


@app.post("/children/add")
async def add_child_route(
    request: Request,
    child_name: str = Form(...),
    child_age: int = Form(12),
):
    """Creates an additional child Matrix account + Observer under the logged-in family."""
    family = await get_current_family(request)
    if not family or not db_pool:
        return RedirectResponse(url="/login", status_code=303)

    existing_children = await get_family_children(family["id"])
    if len(existing_children) >= MAX_CHILDREN_PER_FAMILY:
        raise HTTPException(
            status_code=400,
            detail=f"Maximal {MAX_CHILDREN_PER_FAMILY} Kinder pro Familienkonto möglich.",
        )

    clean_name = child_name.strip()[:40]
    if not clean_name:
        raise HTTPException(status_code=400, detail="Bitte gib einen Vornamen für das Kind ein.")
    clean_age = max(6, min(18, int(child_age)))

    slug = make_slug(clean_name)
    child_id = f"child_{slug}"
    child_localpart = f"kind_{slug}"
    child_matrix_pw = generate_friendly_password()

    try:
        child_reg = await register_matrix_user(child_localpart, child_matrix_pw)
        if child_reg.get("access_token") and child_reg.get("device_id"):
            await set_device_display_name(
                child_reg["access_token"],
                child_reg["device_id"],
                "Eywa Child Safety Observer",
            )
            observer_login = {
                "access_token": child_reg["access_token"],
                "device_id": child_reg["device_id"],
            }
        else:
            observer_login = await login_matrix_observer(child_reg["user_id"], child_matrix_pw)
    except Exception as exc:  # noqa: BLE001
        logger.error("Fehler beim Anlegen des Kinder-Matrix-Accounts: %s", exc)
        raise HTTPException(status_code=502, detail=f"Matrix-Account konnte nicht angelegt werden: {exc}")

    await db_pool.execute(
        """
        INSERT INTO children (
            id, family_id, child_user_id, child_name, child_age,
            child_access_token, child_device_id
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        """,
        child_id,
        family["id"],
        child_reg["user_id"],
        clean_name,
        clean_age,
        observer_login["access_token"],
        observer_login["device_id"],
    )

    existing_pws: Dict[str, Any] = {}
    pw_cookie = request.cookies.get("eywa_onboarding_pw")
    if pw_cookie:
        try:
            existing_pws = serializer.loads(pw_cookie, max_age=60 * 30)
        except BadSignature:
            existing_pws = {}
    child_pws = dict(existing_pws.get("child_pws") or {})
    child_pws[child_id] = child_matrix_pw
    existing_pws["child_pws"] = child_pws
    existing_pws["reset_notice"] = f"Neues Kind „{clean_name}“ wurde hinzugefügt! Scanne jetzt unten den WhatsApp QR-Code."

    resp = RedirectResponse(url=f"/dashboard?child={child_id}", status_code=303)
    resp.set_cookie(
        "eywa_onboarding_pw",
        serializer.dumps(existing_pws),
        httponly=True,
        samesite="lax",
        secure=True,
        max_age=60 * 30,
    )
    return resp


async def _wait_for_bridge_room_cleanup(user_id: str, max_wait: float = 90.0) -> None:
    """
    Polls Synapse Admin API /joined_rooms until mautrix-whatsapp's async cleanup_on_logout
    finishes deleting/parting rooms (count reaches 0 or stabilizes for 3 checks),
    preventing Synapse deactivate_account 403 'not in room' race errors.
    """
    try:
        admin_token = await get_synapse_admin_token()
    except Exception:  # noqa: BLE001
        await asyncio.sleep(10)
        return

    elapsed = 0.0
    interval = 2.5
    last_count: Optional[int] = None
    stable_checks = 0
    async with httpx.AsyncClient(timeout=15.0) as client:
        while elapsed < max_wait:
            await asyncio.sleep(interval)
            elapsed += interval
            try:
                resp = await client.get(
                    f"{MATRIX_HOMESERVER_URL}/_synapse/admin/v1/users/{user_id}/joined_rooms",
                    headers={"Authorization": f"Bearer {admin_token}"},
                )
                if resp.status_code != 200:
                    continue
                total = int(resp.json().get("total", 0))
                if total == 0:
                    return
                if last_count is not None and total == last_count:
                    stable_checks += 1
                    if stable_checks >= 3:
                        return
                else:
                    stable_checks = 0
                last_count = total
            except Exception:  # noqa: BLE001
                continue


async def _cleanup_and_deactivate_users_bg(user_ids: List[str]) -> None:
    """Background task: logs out WhatsApp sessions, waits for bridge room cleanup, then deactivates Synapse users."""
    try:
        users_with_logins: List[str] = []
        for uid in user_ids:
            if await _logout_whatsapp_bridge(uid):
                users_with_logins.append(uid)

        for uid in users_with_logins:
            await _wait_for_bridge_room_cleanup(uid)

        for uid in user_ids:
            await deactivate_matrix_user(uid)
        logger.info("Hintergrund-Bereinigung & Synapse-Deaktivierung abgeschlossen für: %s", ", ".join(user_ids))
    except Exception as exc:  # noqa: BLE001
        logger.warning("Fehler in Hintergrund-Bereinigung für %s: %s", user_ids, exc)


@app.post("/children/{child_id}/edit")
async def edit_child_route(
    request: Request,
    child_id: str,
    child_name: str = Form(...),
    child_age: int = Form(...),
):
    """Updates a child's display name and age (synced live into eywa-guardian for Gemini calibration)."""
    family = await get_current_family(request)
    if not family or not db_pool:
        return RedirectResponse(url="/login", status_code=303)

    children = await get_family_children(family["id"])
    target = next((c for c in children if c["id"] == child_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="Kind nicht gefunden.")

    clean_name = child_name.strip()[:40]
    if not clean_name:
        return RedirectResponse(url=f"/dashboard?child={child_id}&err=child_name", status_code=303)
    clean_age = max(6, min(18, int(child_age)))

    await db_pool.execute(
        "UPDATE children SET child_name = $1, child_age = $2 WHERE id = $3 AND family_id = $4",
        clean_name,
        clean_age,
        child_id,
        family["id"],
    )
    if child_id == family["id"]:
        await db_pool.execute(
            "UPDATE families SET child_name = $1, child_age = $2 WHERE id = $3",
            clean_name,
            clean_age,
            family["id"],
        )
    return RedirectResponse(url=f"/dashboard?child={child_id}&notice=child_updated", status_code=303)


@app.post("/children/{child_id}/delete")
async def delete_child_route(request: Request, child_id: str):
    """Removes a single child from a family (only when at least one other child remains)."""
    family = await get_current_family(request)
    if not family or not db_pool:
        return RedirectResponse(url="/login", status_code=303)

    children = await get_family_children(family["id"])
    target = next((c for c in children if c["id"] == child_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="Kind nicht gefunden.")
    if len(children) <= 1:
        raise HTTPException(
            status_code=400,
            detail="Das letzte Kind kann nicht einzeln entfernt werden. Nutze unten „Konto & Daten löschen“.",
        )

    await db_pool.execute(
        "DELETE FROM children WHERE id = $1 AND family_id = $2",
        child_id,
        family["id"],
    )
    asyncio.create_task(_cleanup_and_deactivate_users_bg([target["child_user_id"]]))
    return RedirectResponse(url="/dashboard", status_code=303)


@app.post("/api/invites/create")
async def api_create_invite(request: Request) -> JSONResponse:
    """Generates a single-use invite code for the logged-in family and optionally emails it."""
    family = await get_current_family(request)
    if not family or not db_pool:
        raise HTTPException(status_code=401, detail="Nicht angemeldet.")

    body = await request.json()
    recipient_email = (body.get("recipient_email") or "").strip().lower()
    if recipient_email and "@" not in recipient_email:
        return JSONResponse(status_code=400, content={"ok": False, "error": "Bitte gib eine gültige E-Mail-Adresse ein."})

    count_row = await db_pool.fetchrow(
        "SELECT COUNT(*) AS cnt FROM invite_codes WHERE created_by_family_id = $1",
        family["id"],
    )
    existing_count = int(count_row["cnt"]) if count_row else 0
    if existing_count >= MAX_INVITES_PER_FAMILY:
        return JSONResponse(
            status_code=400,
            content={"ok": False, "error": f"Du hast dein Kontingent von {MAX_INVITES_PER_FAMILY} Einladungen bereits ausgeschöpft."},
        )

    code = generate_invite_code()
    await db_pool.execute(
        """
        INSERT INTO invite_codes (code, created_by_family_id, recipient_email)
        VALUES ($1, $2, $3)
        """,
        code,
        family["id"],
        recipient_email,
    )

    invite_url = f"https://{MATRIX_DOMAIN}/register?code={code}"
    email_sent = False
    email_error = None
    if recipient_email:
        try:
            import asyncio
            await asyncio.to_thread(
                send_invite_email_sync,
                recipient_email,
                code,
                invite_url,
                family.get("language") or detect_language(request),
            )
            email_sent = True
        except Exception as exc:  # noqa: BLE001
            logger.error("Fehler beim Senden der Einladungs-E-Mail an %s: %s", recipient_email, exc)
            email_error = "Code wurde erstellt, aber die E-Mail konnte nicht gesendet werden. Du kannst den Link einfach kopieren!"

    return JSONResponse(
        content={
            "ok": True,
            "code": code,
            "invite_url": invite_url,
            "recipient_email": recipient_email,
            "email_sent": email_sent,
            "email_error": email_error,
            "invites_remaining": max(0, MAX_INVITES_PER_FAMILY - (existing_count + 1)),
        }
    )


@app.post("/api/rooms/trust")
async def api_toggle_room_trust(request: Request) -> JSONResponse:
    """Marks or unmarks a room as trusted strictly for a child belonging to the logged-in family."""
    family = await get_current_family(request)
    if not family or not db_pool:
        raise HTTPException(status_code=401, detail="Nicht angemeldet.")

    body = await request.json()
    room_id = body.get("room_id", "")
    child_id = body.get("child_id") or None
    is_trusted = bool(body.get("is_trusted", False))
    if not room_id:
        raise HTTPException(status_code=400, detail="room_id fehlt.")

    child = await resolve_child_for_family(family["id"], child_id)
    if not child:
        raise HTTPException(status_code=404, detail="Kind nicht gefunden.")

    room_row = await db_pool.fetchrow(
        """
        UPDATE family_rooms
        SET is_trusted = $1
        WHERE family_id = $2 AND room_id = $3
        RETURNING display_name, is_group_chat
        """,
        is_trusted,
        child["id"],
        room_id,
    )
    if room_row:
        if is_trusted:
            await db_pool.execute(
                """
                INSERT INTO trusted_room_names (family_id, display_name, is_group_chat)
                VALUES ($1, $2, $3)
                ON CONFLICT DO NOTHING
                """,
                child["id"],
                room_row["display_name"],
                room_row["is_group_chat"],
            )
        else:
            await db_pool.execute(
                """
                DELETE FROM trusted_room_names
                WHERE family_id = $1 AND display_name = $2 AND is_group_chat = $3
                """,
                child["id"],
                room_row["display_name"],
                room_row["is_group_chat"],
            )
    return JSONResponse(content={"ok": True, "room_id": room_id, "is_trusted": is_trusted})


@app.post("/api/rooms/summary")
async def api_room_summary(request: Request) -> JSONResponse:
    """Requests an anonymized group summary from eywa-guardian for a group belonging to a child of this family."""
    family = await get_current_family(request)
    if not family or not db_pool:
        raise HTTPException(status_code=401, detail="Nicht angemeldet.")

    body = await request.json()
    room_id = body.get("room_id", "")
    child_id = body.get("child_id") or None
    if not room_id:
        raise HTTPException(status_code=400, detail="room_id fehlt.")

    child = await resolve_child_for_family(family["id"], child_id)
    if not child:
        raise HTTPException(status_code=404, detail="Kind nicht gefunden.")

    # Strict tenant isolation & privacy check: only allow group chats belonging to this child!
    room_row = await db_pool.fetchrow(
        "SELECT display_name, is_group_chat FROM family_rooms WHERE family_id = $1 AND room_id = $2",
        child["id"],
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
                json={"family_id": child["id"], "room_id": room_id, "limit": 40},
            )
            return JSONResponse(status_code=resp.status_code, content=resp.json())
    except Exception as exc:  # noqa: BLE001
        logger.error("Fehler beim Abrufen der Gruppen-Zusammenfassung vom Guardian: %s", exc)
        return JSONResponse(
            status_code=200,
            content={"ok": False, "error": "Der Guardian-Dienst antwortet gerade nicht. Bitte versuche es gleich erneut."},
        )


@app.post("/api/element-x/verify")
async def api_element_x_verify(request: Request) -> JSONResponse:
    """Triggers an active SAS verification popup from Eywa Child Safety Observer to the child's Element X device."""
    family = await get_current_family(request)
    if not family or not db_pool:
        raise HTTPException(status_code=401, detail="Nicht angemeldet.")

    child_id = None
    try:
        body = await request.json()
        if isinstance(body, dict):
            child_id = body.get("child_id") or None
    except Exception:  # noqa: BLE001
        pass

    child = await resolve_child_for_family(family["id"], child_id)
    if not child:
        raise HTTPException(status_code=404, detail="Kind nicht gefunden.")

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                f"{GUARDIAN_INTERNAL_URL}/internal/verify-device",
                headers={"Authorization": f"Bearer {SESSION_SECRET}"},
                json={"family_id": child["id"]},
            )
            return JSONResponse(status_code=resp.status_code, content=resp.json())
    except Exception as exc:  # noqa: BLE001
        logger.error("Fehler beim Auslösen der Element-X Verifizierung: %s", exc)
        return JSONResponse(
            status_code=200,
            content={"ok": False, "error": "Der Guardian-Dienst antwortet gerade nicht. Bitte versuche es gleich erneut."},
        )


@app.post("/api/whatsapp/reconnect")
async def whatsapp_reconnect(request: Request) -> JSONResponse:
    """Logs out existing WhatsApp bridge session(s) for a child so the parent can cleanly re-link (e.g. for Mode 2 / Element X)."""
    family = await get_current_family(request)
    if not family:
        raise HTTPException(status_code=401, detail="Nicht angemeldet.")

    child_id = None
    try:
        body = await request.json()
        if isinstance(body, dict):
            child_id = body.get("child_id") or None
    except Exception:  # noqa: BLE001
        pass

    child = await resolve_child_for_family(family["id"], child_id)
    if not child:
        raise HTTPException(status_code=404, detail="Kind nicht gefunden.")

    await _logout_whatsapp_bridge(child["child_user_id"])
    if db_pool:
        # Preserve trusted room names so they are automatically re-trusted after WhatsApp re-sync
        await db_pool.execute(
            """
            INSERT INTO trusted_room_names (family_id, display_name, is_group_chat)
            SELECT family_id, display_name, is_group_chat
            FROM family_rooms
            WHERE family_id = $1 AND is_trusted = TRUE
            ON CONFLICT DO NOTHING
            """,
            child["id"],
        )
        await db_pool.execute("DELETE FROM family_rooms WHERE family_id = $1", child["id"])
        await db_pool.execute(
            "UPDATE children SET whatsapp_connected = FALSE, whatsapp_connected_at = NULL WHERE id = $1",
            child["id"],
        )
        if child["id"] == family["id"]:
            await db_pool.execute(
                "UPDATE families SET whatsapp_connected = FALSE WHERE id = $1",
                family["id"],
            )
    return JSONResponse(content={"ok": True})


@app.post("/api/whatsapp/qr/start")
async def whatsapp_qr_start(request: Request) -> JSONResponse:
    """Starts a WhatsApp QR-Code login via mautrix-whatsapp Provisioning API v3."""
    family = await get_current_family(request)
    if not family:
        raise HTTPException(status_code=401, detail="Nicht angemeldet.")

    child_id = None
    try:
        body = await request.json()
        if isinstance(body, dict):
            child_id = body.get("child_id") or None
    except Exception:  # noqa: BLE001
        pass

    child = await resolve_child_for_family(family["id"], child_id)
    if not child:
        raise HTTPException(status_code=404, detail="Kind nicht gefunden.")

    user_id = child["child_user_id"]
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
    child_id = body.get("child_id") or None
    if not login_id or not step_id:
        raise HTTPException(status_code=400, detail="login_id und step_id erforderlich.")

    child = await resolve_child_for_family(family["id"], child_id)
    if not child:
        raise HTTPException(status_code=404, detail="Kind nicht gefunden.")

    user_id = child["child_user_id"]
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
            "UPDATE children SET whatsapp_connected = TRUE, whatsapp_connected_at = NOW() WHERE id = $1",
            child["id"],
        )
        if child["id"] == family["id"]:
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
    child_id: Optional[str] = Form(None),
):
    """Generates a new Matrix password for either the parent or a specific child account."""
    family = await get_current_family(request)
    if not family:
        return RedirectResponse(url="/login", status_code=303)

    target_child = None
    if target == "parent":
        user_id = family["parent_user_id"]
    elif target == "child":
        target_child = await resolve_child_for_family(family["id"], child_id)
        if not target_child:
            raise HTTPException(status_code=404, detail="Kind nicht gefunden.")
        user_id = target_child["child_user_id"]
    else:
        raise HTTPException(status_code=400, detail="Ungültiges Zielkonto.")

    new_pw = generate_friendly_password()
    try:
        await reset_matrix_password(user_id, new_pw)
    except Exception as exc:  # noqa: BLE001
        logger.error("Fehler beim Zurücksetzen des Matrix-Passworts für %s: %s", user_id, exc)
        raise HTTPException(status_code=502, detail=f"Passwort konnte nicht zurückgesetzt werden: {exc}")

    # Preserve other passwords if still present in onboarding cookie
    existing_pws: Dict[str, Any] = {}
    pw_cookie = request.cookies.get("eywa_onboarding_pw")
    if pw_cookie:
        try:
            existing_pws = serializer.loads(pw_cookie, max_age=60 * 30)
        except BadSignature:
            existing_pws = {}

    if target == "parent":
        existing_pws["parent_pw"] = new_pw
        existing_pws["reset_notice"] = "Neues Passwort für deinen Eltern-Account wurde erstellt!"
    else:
        assert target_child is not None
        child_pws = dict(existing_pws.get("child_pws") or {})
        child_pws[target_child["id"]] = new_pw
        existing_pws["child_pws"] = child_pws
        existing_pws["reset_notice"] = f"Neues Passwort für {target_child['child_name']}s Account wurde erstellt!"

    redirect_url = f"/dashboard?child={child_id}" if child_id else "/dashboard"
    resp = RedirectResponse(url=redirect_url, status_code=303)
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
    """Deletes the family and all children from the portal & schedules clean bridge logout + Synapse deactivation."""
    family = await get_current_family(request)
    if not family or not db_pool:
        return RedirectResponse(url="/login", status_code=303)

    children = await get_family_children(family["id"])
    user_ids = [c["child_user_id"] for c in children] + [family["parent_user_id"]]

    # Remove family row immediately (cascades to children & family_rooms; eywa-guardian stops observers within 10s)
    await db_pool.execute("DELETE FROM families WHERE id = $1", family["id"])

    # Run WhatsApp bridge logout + wait for async room cleanup + Synapse deactivation in background
    asyncio.create_task(_cleanup_and_deactivate_users_bg(user_ids))

    resp = RedirectResponse(url="/", status_code=303)
    resp.delete_cookie("eywa_session")
    resp.delete_cookie("eywa_onboarding_pw")
    return resp
