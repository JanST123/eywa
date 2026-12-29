"""Dynamic Multi-Tenant PostgreSQL backend and Synapse auto-provisioning for eywa-guardian."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import os
import secrets
from typing import Dict, List, Optional

from aiohttp import web
import asyncpg
import httpx

from src.config import (
    AnalysisConfig,
    AppConfig,
    BridgesConfig,
    FamilyConfig,
    GeminiConfig,
    HomeserverConfig,
    MatrixAccountConfig,
    StorageConfig,
)
from src.guardian import FamilyObserver, MatrixGuardianService
from src.metrics import metrics

logger = logging.getLogger(__name__)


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
    whatsapp_connected_at TIMESTAMPTZ,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    language TEXT NOT NULL DEFAULT 'de',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE families ADD COLUMN IF NOT EXISTS language TEXT NOT NULL DEFAULT 'de';

ALTER TABLE children ADD COLUMN IF NOT EXISTS whatsapp_connected_at TIMESTAMPTZ;
UPDATE children SET whatsapp_connected_at = created_at WHERE whatsapp_connected = TRUE AND whatsapp_connected_at IS NULL;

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
    language TEXT NOT NULL DEFAULT 'de',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE families ADD COLUMN IF NOT EXISTS language TEXT NOT NULL DEFAULT 'de';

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

CREATE TABLE IF NOT EXISTS guardian_bot_state (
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
"""


async def register_matrix_user_via_shared_secret(
    homeserver_url: str,
    shared_secret: str,
    username: str,
    password: str,
    admin: bool = False,
) -> Dict[str, str]:
    """Registers a Matrix user using Synapse's /_synapse/admin/v1/register HMAC shared secret."""
    base = homeserver_url.rstrip("/")
    async with httpx.AsyncClient(timeout=20.0) as client:
        nonce_resp = await client.get(f"{base}/_synapse/admin/v1/register")
        nonce_resp.raise_for_status()
        nonce = nonce_resp.json()["nonce"]

        mac = hmac.new(key=shared_secret.encode("utf-8"), digestmod=hashlib.sha1)
        mac.update(nonce.encode("utf-8"))
        mac.update(b"\x00")
        mac.update(username.encode("utf-8"))
        mac.update(b"\x00")
        mac.update(password.encode("utf-8"))
        mac.update(b"\x00")
        mac.update(b"admin" if admin else b"notadmin")

        payload = {
            "nonce": nonce,
            "username": username,
            "password": password,
            "admin": admin,
            "mac": mac.hexdigest(),
        }
        reg_resp = await client.post(f"{base}/_synapse/admin/v1/register", json=payload)
        reg_resp.raise_for_status()
        return reg_resp.json()


class MultiTenantGuardianRunner:
    """
    Runs MatrixGuardianService in dynamic multi-tenant mode backed by PostgreSQL (`eywa_portal`).
    Automatically spawns and stops FamilyObserver tasks as families register or delete their accounts.
    """

    def __init__(self, db_url: str) -> None:
        self.db_url = db_url
        self.pool: Optional[asyncpg.Pool] = None
        self.service: Optional[MatrixGuardianService] = None
        self.observer_tasks: Dict[str, asyncio.Task] = {}
        self._stopping = False

    async def _get_bot_kv(self, key: str) -> Optional[str]:
        assert self.pool is not None
        row = await self.pool.fetchrow("SELECT value FROM guardian_bot_state WHERE key = $1", key)
        return row["value"] if row else None

    async def _set_bot_kv(self, key: str, value: str) -> None:
        assert self.pool is not None
        await self.pool.execute(
            """
            INSERT INTO guardian_bot_state (key, value) VALUES ($1, $2)
            ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
            """,
            key,
            value,
        )

    async def _ensure_guardian_bot_credentials(self, homeserver_url: str, domain: str) -> MatrixAccountConfig:
        """Restores or automatically registers @guardian:<domain> via Synapse shared secret."""
        bot_localpart = os.environ.get("GUARDIAN_BOT_LOCALPART", "guardian")
        bot_user_id = f"@{bot_localpart}:{domain}"

        saved_token = await self._get_bot_kv("access_token")
        saved_device = await self._get_bot_kv("device_id")
        if saved_token and saved_device:
            return MatrixAccountConfig(
                user_id=bot_user_id,
                access_token=saved_token,
                device_id=saved_device,
                device_name="Eywa Guardian Bot",
            )

        shared_secret = os.environ.get("SYNAPSE_REGISTRATION_SHARED_SECRET", "")
        if not shared_secret:
            raise RuntimeError(
                "SYNAPSE_REGISTRATION_SHARED_SECRET muss gesetzt sein, um @guardian automatisch anzulegen."
            )

        password = secrets.token_urlsafe(32)
        logger.info("Registriere Guardian-Bot Account %s auf %s...", bot_user_id, homeserver_url)
        data = await register_matrix_user_via_shared_secret(
            homeserver_url=homeserver_url,
            shared_secret=shared_secret,
            username=bot_localpart,
            password=password,
            admin=False,
        )
        access_token = data["access_token"]
        device_id = data["device_id"]
        await self._set_bot_kv("access_token", access_token)
        await self._set_bot_kv("device_id", device_id)
        logger.info("Guardian-Bot %s erfolgreich registriert (Device: %s).", bot_user_id, device_id)

        return MatrixAccountConfig(
            user_id=bot_user_id,
            access_token=access_token,
            device_id=device_id,
            device_name="Eywa Guardian Bot",
        )

    async def _load_active_families(self) -> List[FamilyConfig]:
        assert self.pool is not None
        rows = await self.pool.fetch(
            """
            SELECT
                c.id AS id,
                f.email AS email,
                f.parent_user_id AS parent_user_id,
                f.language AS language,
                c.child_user_id AS child_user_id,
                c.child_name AS child_name,
                c.child_age AS child_age,
                c.child_access_token AS child_access_token,
                c.child_device_id AS child_device_id,
                c.parent_alert_room_id AS parent_alert_room_id
            FROM children c
            JOIN families f ON c.family_id = f.id
            WHERE c.is_active = TRUE AND f.is_active = TRUE
            ORDER BY c.created_at ASC
            """
        )
        result: List[FamilyConfig] = []
        for r in rows:
            result.append(
                FamilyConfig(
                    family_id=r["id"],
                    child_name=r["child_name"],
                    child_age=r["child_age"],
                    child=MatrixAccountConfig(
                        user_id=r["child_user_id"],
                        access_token=r["child_access_token"],
                        device_id=r["child_device_id"],
                        device_name="Eywa Child Safety Observer",
                    ),
                    parent_user_ids=[r["parent_user_id"]],
                    parent_email=r["email"] or "",
                    parent_alert_room_id=r["parent_alert_room_id"] or "",
                    language=r["language"] or "de",
                )
            )
        return result

    async def _sync_tenants_loop(self) -> None:
        """Polls PostgreSQL every 10 seconds to dynamically add or remove FamilyObserver tasks."""
        assert self.service is not None
        assert self.pool is not None

        while not self._stopping:
            try:
                active_families = await self._load_active_families()
                active_ids = {f.family_id for f in active_families}

                # 1. Start observers for newly registered families
                for fam in active_families:
                    if fam.family_id in self.service.observers:
                        # Sync live profile updates (language, name, age) from Dashboard without restarting observer
                        live_fam = self.service.observers[fam.family_id].family
                        live_fam.language = fam.language
                        live_fam.child_name = fam.child_name
                        live_fam.child_age = fam.child_age
                    if fam.family_id not in self.service.observers:
                        logger.info(
                            "Neue Familie '%s' (%s) erkannt — starte dynamischen Observer...",
                            fam.family_id,
                            fam.child.user_id,
                        )
                        obs = FamilyObserver(
                            app_config=self.service.config,
                            family_config=fam,
                            state_store=self.service.state,
                            bridge_detector=self.service.bridge_detector,
                            analyzer=self.service.analyzer,
                            guardian_bot_service=self.service,
                        )
                        self.service.observers[fam.family_id] = obs
                        self.service.config.families.append(fam)

                        # Create parent control room and persist room_id back to PostgreSQL
                        try:
                            room_id = await self.service.ensure_parent_alert_room(fam)
                            await self.pool.execute(
                                "UPDATE children SET parent_alert_room_id = $1 WHERE id = $2",
                                room_id,
                                fam.family_id,
                            )
                        except Exception as exc:  # noqa: BLE001
                            logger.warning("Konnte Kontrollraum für %s noch nicht erstellen: %s", fam.family_id, exc)

                        task = asyncio.create_task(
                            self.service._run_observer_loop(obs),
                            name=f"observer_{fam.family_id}",
                        )
                        self.observer_tasks[fam.family_id] = task

                # 2. Stop observers for deleted / deactivated families
                for existing_id in list(self.service.observers.keys()):
                    if existing_id not in active_ids:
                        logger.info("Familie '%s' wurde entfernt — stoppe Observer...", existing_id)
                        task = self.observer_tasks.pop(existing_id, None)
                        if task:
                            task.cancel()
                        obs = self.service.observers.pop(existing_id, None)
                        if obs:
                            try:
                                await obs.client.close()
                            except Exception:  # noqa: BLE001
                                pass
                        self.service.config.families = [
                            f for f in self.service.config.families if f.family_id != existing_id
                        ]
            except asyncio.CancelledError:
                break
            except Exception as exc:  # noqa: BLE001
                if self._stopping:
                    break
                logger.error("Fehler im Multi-Tenant DB-Sync-Loop: %s", exc)

            await asyncio.sleep(10)

    async def _monitor_whatsapp_connections_loop(self) -> None:
        """
        Periodically checks mautrix-whatsapp Provisioning API v3 for children marked
        as whatsapp_connected=TRUE. If a child's WhatsApp linked device was removed
        (or expired after 14 days offline), marks them disconnected and notifies parents
        via email and Matrix. Requires 2 consecutive empty checks to avoid false positives.
        """
        assert self.pool is not None
        assert self.service is not None

        wa_bridge_url = os.environ.get(
            "WHATSAPP_BRIDGE_URL",
            "http://mautrix-whatsapp.eywa.svc.cluster.local:29318",
        ).rstrip("/")
        wa_secret = os.environ.get("WHATSAPP_PROVISIONING_SECRET", "").strip()
        if not wa_secret:
            logger.info("WHATSAPP_PROVISIONING_SECRET nicht gesetzt — WhatsApp-Trennungsüberwachung inaktiv.")
            return

        consecutive_missing: Dict[str, int] = {}
        headers = {"Authorization": f"Bearer {wa_secret}"}

        # Short initial delay so bridge & observers finish booting first
        await asyncio.sleep(30)

        while not self._stopping:
            try:
                rows = await self.pool.fetch(
                    """
                    SELECT
                        c.id AS child_id,
                        c.family_id AS family_id,
                        c.child_user_id AS child_user_id,
                        c.child_name AS child_name,
                        f.email AS parent_email,
                        f.language AS language
                    FROM children c
                    JOIN families f ON c.family_id = f.id
                    WHERE c.is_active = TRUE
                      AND f.is_active = TRUE
                      AND c.whatsapp_connected = TRUE
                      AND (
                          c.whatsapp_connected_at IS NULL
                          OR c.whatsapp_connected_at < NOW() - INTERVAL '2 minutes'
                      )
                    """
                )
                active_checked_ids = {r["child_id"] for r in rows}
                for cid in list(consecutive_missing.keys()):
                    if cid not in active_checked_ids:
                        consecutive_missing.pop(cid, None)

                if rows:
                    async with httpx.AsyncClient(timeout=10.0) as client:
                        for r in rows:
                            child_id = r["child_id"]
                            child_user_id = r["child_user_id"]
                            try:
                                resp = await client.get(
                                    f"{wa_bridge_url}/_matrix/provision/v3/logins",
                                    params={"user_id": child_user_id},
                                    headers=headers,
                                )
                            except Exception as exc:  # noqa: BLE001
                                logger.debug("Bridge-Statusabfrage für %s fehlgeschlagen: %s", child_user_id, exc)
                                continue

                            if resp.status_code != 200:
                                continue

                            login_ids = resp.json().get("login_ids") or []
                            if len(login_ids) > 0:
                                consecutive_missing.pop(child_id, None)
                                continue

                            misses = consecutive_missing.get(child_id, 0) + 1
                            consecutive_missing[child_id] = misses
                            if misses < 2:
                                logger.info(
                                    "[%s] Keine aktive WhatsApp-Session erkannt (Prüfung 1/2) — warte Bestätigung ab.",
                                    child_id,
                                )
                                continue

                            # Confirmed disconnected (2 consecutive checks) -> update DB & notify parents once
                            consecutive_missing.pop(child_id, None)
                            logger.warning(
                                "[%s] WhatsApp-Verbindung für %s (%s) wurde getrennt — benachrichtige Eltern.",
                                child_id,
                                r["child_name"],
                                child_user_id,
                            )
                            await self.pool.execute(
                                "UPDATE children SET whatsapp_connected = FALSE, whatsapp_connected_at = NULL WHERE id = $1",
                                child_id,
                            )
                            if child_id == r["family_id"]:
                                await self.pool.execute(
                                    "UPDATE families SET whatsapp_connected = FALSE WHERE id = $1",
                                    r["family_id"],
                                )

                            # Send Matrix alert to parent control room (if observer active)
                            obs = self.service.observers.get(child_id)
                            if obs:
                                msg = (
                                    f"⚠️ **WhatsApp-Verbindung für {r['child_name']} wurde getrennt**\n\n"
                                    f"Solange WhatsApp nicht wieder verknüpft ist, kann eywa! keine neuen Nachrichten oder Kontakte prüfen.\n"
                                    f"Mögliche Ursachen: Das verknüpfte Gerät *„Eywa Safe Messenger“* wurde in WhatsApp entfernt, "
                                    f"oder WhatsApp war im Modus 2 länger als 14 Tage offline.\n\n"
                                    f"👉 Bitte verbinde WhatsApp im Dashboard auf https://eywa.chat/dashboard?child={child_id} erneut per QR-Code."
                                )
                                try:
                                    await self.service.send_parent_message(obs.family, msg)
                                except Exception as exc:  # noqa: BLE001
                                    logger.warning("Matrix-Hinweis bei WhatsApp-Trennung fehlgeschlagen: %s", exc)

                            # Send email alert to parents
                            parent_email = r["parent_email"] or ""
                            if parent_email and self.service.emailer.enabled:
                                sent = await self.service.emailer.send_whatsapp_disconnected_email(
                                    to_email=parent_email,
                                    child_name=r["child_name"],
                                    child_id=child_id,
                                    language=r["language"] or "de",
                                )
                                metrics.inc_email_sent("disconnect", bool(sent))
            except asyncio.CancelledError:
                break
            except Exception as exc:  # noqa: BLE001
                logger.error("Fehler in WhatsApp-Trennungsüberwachung: %s", exc)

            await asyncio.sleep(60)

    async def start(self) -> None:
        self.pool = await asyncpg.create_pool(self.db_url, min_size=1, max_size=5)
        async with self.pool.acquire() as conn:
            await conn.execute(SCHEMA_SQL)

        homeserver_url = os.environ.get("MATRIX_HOMESERVER_URL", "http://matrix-synapse.eywa.svc.cluster.local:8008")
        domain = os.environ.get("MATRIX_DOMAIN", "eywa.chat")
        gemini_key = os.environ.get("GEMINI_API_KEY", "")
        gemini_model = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")
        data_dir = os.environ.get("GUARDIAN_DATA_DIR", "/data")

        if not gemini_key:
            raise RuntimeError("GEMINI_API_KEY Umgebungsvariable fehlt!")

        bot_cfg = await self._ensure_guardian_bot_credentials(homeserver_url, domain)
        initial_families = await self._load_active_families()

        app_cfg = AppConfig(
            homeserver=HomeserverConfig(url=homeserver_url, domain=domain),
            guardian_bot=bot_cfg,
            gemini=GeminiConfig(api_key=gemini_key, model=gemini_model, store_interactions=False),
            analysis=AnalysisConfig(
                batch_message_threshold=int(os.environ.get("BATCH_MESSAGE_THRESHOLD", "8")),
                max_wait_seconds=int(os.environ.get("MAX_WAIT_SECONDS", "600")),
                context_window_messages=int(os.environ.get("CONTEXT_WINDOW_MESSAGES", "25")),
                min_alert_severity=os.environ.get("MIN_ALERT_SEVERITY", "medium"),
                default_summary_messages=int(os.environ.get("DEFAULT_SUMMARY_MESSAGES", "40")),
                alert_cooldown_days=int(os.environ.get("ALERT_COOLDOWN_DAYS", "14")),
            ),
            bridges=BridgesConfig(
                only_monitor_bridged_rooms=True,
                bot_user_ids=[
                    f"@whatsappbot:{domain}",
                    f"@signalbot:{domain}",
                    f"@telegrambot:{domain}",
                ],
                ghost_user_prefixes=["@whatsapp_", "@signal_", "@telegram_"],
            ),
            families=initial_families,
            storage=StorageConfig(data_dir=data_dir, log_level=os.environ.get("LOG_LEVEL", "INFO")),
        )

        self.service = MatrixGuardianService(app_cfg)
        self.service.pg_pool = self.pool
        await self.service.state.initialize()

        # Start lightweight internal HTTP API (port 8081) for eywa-portal dashboard summaries
        internal_secret = os.environ.get("GUARDIAN_INTERNAL_SECRET", "")
        internal_port = int(os.environ.get("GUARDIAN_INTERNAL_PORT", "8081"))
        web_runner = await self._start_internal_api(internal_port, internal_secret)

        bot_task = asyncio.create_task(self.service._run_bot_loop(), name="guardian_bot_loop")
        timer_task = asyncio.create_task(self.service._periodic_timer_loop(), name="periodic_timer_loop")
        tenant_task = asyncio.create_task(self._sync_tenants_loop(), name="tenant_sync_loop")
        wa_monitor_task = asyncio.create_task(self._monitor_whatsapp_connections_loop(), name="wa_disconnect_monitor")

        for fam_id, obs in self.service.observers.items():
            self.observer_tasks[fam_id] = asyncio.create_task(
                self.service._run_observer_loop(obs),
                name=f"observer_{fam_id}",
            )

        try:
            await asyncio.gather(bot_task, timer_task, tenant_task, wa_monitor_task)
        finally:
            await web_runner.cleanup()

    async def _start_internal_api(self, port: int, shared_secret: str) -> web.AppRunner:
        """Exposes ClusterIP-only internal endpoints for eywa-portal (on-demand group summaries)."""

        def _authorized(request: web.Request) -> bool:
            if not shared_secret:
                return True
            auth = request.headers.get("Authorization", "")
            return hmac.compare_digest(auth, f"Bearer {shared_secret}")

        async def handle_health(_: web.Request) -> web.Response:
            return web.json_response({"status": "ok"})

        async def handle_metrics(_: web.Request) -> web.Response:
            active_obs = len(self.service.observers) if self.service else 0
            payload = await metrics.render_prometheus(self.pool, active_obs)
            return web.Response(
                text=payload,
                content_type="text/plain",
                charset="utf-8",
            )

        async def handle_summary(request: web.Request) -> web.Response:
            if not _authorized(request):
                return web.json_response({"error": "Unauthorized"}, status=401)
            if not self.service:
                return web.json_response({"error": "Service not ready"}, status=503)

            body = await request.json()
            family_id = body.get("family_id", "")
            room_id = body.get("room_id", "")
            limit = max(5, min(100, int(body.get("limit", 40))))

            observer = self.service.observers.get(family_id)
            if not observer:
                return web.json_response({"error": "Familie aktuell nicht aktiv im Guardian."}, status=404)

            room = observer.client.rooms.get(room_id)
            group_name = (room.display_name or room.name) if room else room_id

            transcript, count, undecrypted = await observer.fetch_recent_room_messages_anonymized(
                room_id=room_id,
                limit=limit,
            )
            if not transcript or count == 0:
                return web.json_response(
                    {
                        "ok": False,
                        "error": (
                            f"Für diese Gruppe liegen aktuell noch keine entschlüsselten Nachrichten im Puffer vor "
                            f"({undecrypted} ältere verschlüsselte Nachrichten ohne lokalen Schlüssel)."
                            if undecrypted > 0
                            else "Für diese Gruppe liegen aktuell noch keine Nachrichten im Puffer vor."
                        ),
                    },
                    status=200,
                )

            try:
                summary = await self.service.analyzer.summarize_group_chat(
                    anonymized_transcript=transcript,
                    group_name=group_name,
                    child_age=observer.family.child_age,
                    language=observer.family.language,
                )
                metrics.inc_ai_summary(ok=True)
            except Exception as exc:  # noqa: BLE001
                metrics.inc_ai_summary(ok=False)
                logger.error(
                    "Fehler bei interner Gruppen-Zusammenfassung (model=%s): %s",
                    self.service.config.gemini.model,
                    exc,
                    exc_info=True,
                )
                return web.json_response({"ok": False, "error": f"KI-Fehler: {exc}"}, status=500)

            return web.json_response(
                {
                    "ok": True,
                    "group_name": group_name,
                    "message_count": count,
                    "main_topics_de": summary.main_topics_de,
                    "overall_mood_de": summary.overall_mood_de,
                    "summary_text_de": summary.summary_text_de,
                    "any_safety_concerns": summary.any_safety_concerns,
                    "safety_note_de": summary.safety_note_de,
                }
            )

        async def handle_verify_status(request: web.Request) -> web.Response:
            if not _authorized(request):
                return web.json_response({"error": "Unauthorized"}, status=401)
            if not self.service:
                return web.json_response({"error": "Service not ready"}, status=503)
            family_id = request.query.get("family_id", "")
            observer = self.service.observers.get(family_id)
            if not observer:
                return web.json_response({"ok": False, "error": "Observer not active"}, status=404)
            status = await observer.check_observer_verification_status()
            return web.json_response({"ok": True, **status})

        async def handle_verify_device(request: web.Request) -> web.Response:
            if not _authorized(request):
                return web.json_response({"error": "Unauthorized"}, status=401)
            if not self.service:
                return web.json_response({"error": "Service not ready"}, status=503)
            body = await request.json()
            family_id = body.get("family_id", "")
            observer = self.service.observers.get(family_id)
            if not observer:
                return web.json_response({"ok": False, "error": "Familie aktuell nicht aktiv im Guardian."}, status=404)

            status = await observer.check_observer_verification_status()
            if status.get("observer_verified"):
                return web.json_response({"ok": True, "already_verified": True, **status})
            other_devs = status.get("other_verified_devices") or []
            if not other_devs:
                return web.json_response(
                    {
                        "ok": False,
                        "already_verified": False,
                        "no_element_x": True,
                        "error": "Kein angemeldetes Element-X-Gerät gefunden. Melde dein Kind zuerst in Element X an.",
                    },
                    status=200,
                )
            tx_id = await observer.sas_verifier.initiate_verification(target_device="*")
            return web.json_response(
                {
                    "ok": True,
                    "already_verified": False,
                    "tx_id": tx_id,
                    "target_devices": other_devs,
                }
            )

        async def handle_bridge_status(request: web.Request) -> web.Response:
            """
            Receives real-time connection state webhooks from mautrix-whatsapp (homeserver.status_endpoint).
            Forwards genuine connection problems (rate limits, IP blocks, auth errors, persistent disconnects)
            as structured ERROR logs so Bugsink alerts immediately, and tracks Prometheus health gauges.
            """
            try:
                body = await request.json()
            except Exception:  # noqa: BLE001
                return web.json_response({"ok": False, "error": "invalid json"}, status=400)

            state_event = str(body.get("state_event") or "UNKNOWN").upper()
            user_id = str(body.get("user_id") or "")
            remote_id = str(body.get("remote_id") or "")
            error_code = str(body.get("error") or "")
            message = str(body.get("message") or "")
            login_key = f"{user_id}:{remote_id}" if (user_id or remote_id) else "unknown"

            metrics.record_bridge_status(state_event, login_key)

            if state_event in ("UNKNOWN_ERROR", "BAD_CREDENTIALS", "TRANSIENT_DISCONNECT"):
                logger.error(
                    "WhatsApp-Bridge Verbindungsproblem [%s] (error=%s, unhealthy_total=%d): %s [user=%s]",
                    state_event,
                    error_code or "none",
                    len(metrics.unhealthy_bridge_logins),
                    message or "(keine Detailmeldung)",
                    user_id or "?",
                )
            else:
                logger.info(
                    "WhatsApp-Bridge Status [%s] für %s (remote=%s)",
                    state_event,
                    user_id or "?",
                    remote_id or "?",
                )
            return web.json_response({"ok": True})

        app = web.Application()
        app.router.add_get("/health", handle_health)
        app.router.add_get("/metrics", handle_metrics)
        app.router.add_post("/internal/summary", handle_summary)
        app.router.add_get("/internal/verify-status", handle_verify_status)
        app.router.add_post("/internal/verify-device", handle_verify_device)
        app.router.add_post("/internal/bridge-status", handle_bridge_status)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "0.0.0.0", port)
        await site.start()
        logger.info("Interne Guardian-API gestartet auf Port %d.", port)
        return runner

    async def stop(self) -> None:
        self._stopping = True
        for task in self.observer_tasks.values():
            task.cancel()
        if self.service:
            await self.service.stop()
        if self.pool:
            await self.pool.close()
