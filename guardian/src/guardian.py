"""Dual-Client Matrix Service: Child Observer Client (E2EE) + Parent Guardian Bot."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import html
import logging
from pathlib import Path
import re
import time
from typing import Dict, List, Optional

from nio import (
    AsyncClient,
    AsyncClientConfig,
    InviteMemberEvent,
    JoinError,
    JoinedRoomsResponse,
    KeyVerificationAccept,
    KeyVerificationCancel,
    KeyVerificationKey,
    KeyVerificationMac,
    KeyVerificationStart,
    LoginResponse,
    MatrixRoom,
    MegolmEvent,
    RoomCreateResponse,
    RoomMessageAudio,
    RoomMessageFile,
    RoomMessageImage,
    RoomMessageMedia,
    RoomMessageText,
    RoomMessageVideo,
    RoomMessagesResponse,
    SyncResponse,
    UnknownToDeviceEvent,
)

from src.analyzer import GeminiSafetyAnalyzer
from src.bridge_detector import BridgeDetector, BridgedRoomInfo
from src.buffer import RoomMessageBuffer
from src.config import AppConfig, FamilyConfig, MatrixAccountConfig
from src.emailer import EmailNotifier
from src.metrics import metrics
from src.models import EphemeralMessage, RiskCategory, SafetyAnalysisResult, SeverityLevel
from src.sas_verifier import SasVerificationManager
from src.state import KnownRoomRecord, StateStore

logger = logging.getLogger(__name__)


def _markdown_to_simple_html(md_text: str) -> str:
    """Converts basic Markdown formatting (bold, bullets, code) to safe Matrix HTML."""
    escaped = html.escape(md_text)
    escaped = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", escaped)
    escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
    return escaped.replace("\n", "<br>\n")


class FamilyObserver:
    """
    Observes a single child's Matrix account via an authorized secondary E2EE device,
    detects new WhatsApp/Signal/Telegram rooms, buffers messages in RAM, and triggers
    Gemini safety scans.
    """

    def __init__(
        self,
        app_config: AppConfig,
        family_config: FamilyConfig,
        state_store: StateStore,
        bridge_detector: BridgeDetector,
        analyzer: GeminiSafetyAnalyzer,
        guardian_bot_service: "MatrixGuardianService",
    ) -> None:
        self.app_config = app_config
        self.family = family_config
        self.state = state_store
        self.bridge_detector = bridge_detector
        self.analyzer = analyzer
        self.bot_service = guardian_bot_service

        self.crypto_dir = Path(app_config.storage.data_dir) / "crypto_store" / family_config.family_id
        self.crypto_dir.mkdir(parents=True, exist_ok=True)

        client_config = AsyncClientConfig(
            max_limit_exceeded=0,
            max_timeouts=0,
            store_sync_tokens=True,
            encryption_enabled=True,
        )
        self.client = AsyncClient(
            homeserver=app_config.homeserver.url,
            user=family_config.child.user_id,
            device_id=family_config.child.device_id or f"GUARD_{family_config.family_id.upper()}",
            store_path=str(self.crypto_dir),
            config=client_config,
        )

        # room_id -> ephemeral in-memory sliding window buffer
        self.buffers: Dict[str, RoomMessageBuffer] = {}
        self.initial_sync_completed: bool = False
        self.parent_room_id: str = family_config.parent_alert_room_id
        self._scan_locks: Dict[str, asyncio.Lock] = {}
        self.sas_verifier = SasVerificationManager(
            client=self.client,
            allowed_user_id=family_config.child.user_id,
            auto_confirm=True,
        )
        self._observer_verified_cache: bool = False
        self._auto_verify_sent_devices: set[str] = set()
        self._last_verify_check_ts: float = 0.0

    async def check_observer_verification_status(self) -> Dict[str, object]:
        """Queries Synapse /keys/query to check if this observer device is cross-signed by the child's self_signing key."""
        import httpx

        uid = self.family.child.user_id
        obs_dev = self.client.device_id or ""
        hs_url = (self.client.homeserver or self.app_config.homeserver.url).rstrip("/")
        token = self.client.access_token or ""
        result: Dict[str, object] = {
            "observer_device_id": obs_dev,
            "has_cross_signing": False,
            "observer_verified": False,
            "other_verified_devices": [],
        }
        if not (hs_url and token and uid and obs_dev):
            return result
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    f"{hs_url}/_matrix/client/v3/keys/query",
                    headers={"Authorization": f"Bearer {token}"},
                    json={"device_keys": {uid: []}},
                )
                if resp.status_code != 200:
                    return result
                data = resp.json()
        except Exception as exc:  # noqa: BLE001
            logger.debug("[%s] Fehler bei /keys/query: %s", self.family.family_id, exc)
            return result

        ssk_obj = (data.get("self_signing_keys") or {}).get(uid) or {}
        ssk_keys = list((ssk_obj.get("keys") or {}).keys())
        if not ssk_keys:
            return result
        ssk_key_id = ssk_keys[0]
        result["has_cross_signing"] = True

        dev_map = (data.get("device_keys") or {}).get(uid) or {}
        obs_sigs = ((dev_map.get(obs_dev) or {}).get("signatures") or {}).get(uid) or {}
        obs_verified = ssk_key_id in obs_sigs
        result["observer_verified"] = obs_verified
        if obs_verified:
            self._observer_verified_cache = True

        other_verified: List[str] = []
        for dev_id, dev_info in dev_map.items():
            if dev_id == obs_dev:
                continue
            sigs = ((dev_info or {}).get("signatures") or {}).get(uid) or {}
            if ssk_key_id in sigs:
                other_verified.append(dev_id)
        result["other_verified_devices"] = other_verified
        return result

    async def maybe_auto_request_verification(self) -> None:
        """
        Periodically checks if a verified Element X device logged in while this observer
        is still unsigned, and automatically pushes a one-time SAS verification popup to it.
        """
        if self._observer_verified_cache:
            return
        now = time.monotonic()
        if now - self._last_verify_check_ts < 25.0:
            return
        self._last_verify_check_ts = now

        status = await self.check_observer_verification_status()
        if status.get("observer_verified"):
            return
        other_devs = status.get("other_verified_devices") or []
        new_devs = [d for d in other_devs if d not in self._auto_verify_sent_devices]
        if not new_devs:
            return
        for dev_id in new_devs:
            self._auto_verify_sent_devices.add(dev_id)
        try:
            tx_id = await self.sas_verifier.initiate_verification(target_device="*")
            logger.info(
                "[%s] Neues verifiziertes Element-X Gerät (%s) erkannt, Observer noch unsigniert -> automatische Verifizierungsanfrage gesendet (tx=%s).",
                self.family.family_id,
                ",".join(new_devs),
                tx_id,
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("[%s] Automatische Verifizierungsanfrage fehlgeschlagen: %s", self.family.family_id, exc)

    async def on_to_device_event(self, event: object) -> None:
        """Handles interactive SAS emoji verification events from the child's Element client."""
        try:
            if isinstance(event, UnknownToDeviceEvent):
                await self.sas_verifier.handle_unknown_to_device(event)
            elif isinstance(event, KeyVerificationStart):
                await self.sas_verifier.handle_start(event)
            elif isinstance(event, KeyVerificationAccept):
                await self.sas_verifier.handle_accept(event)
            elif isinstance(event, KeyVerificationKey):
                session = await self.sas_verifier.handle_key(event)
                if session and not self.sas_verifier.auto_confirm:
                    msg = (
                        f"🔐 **Geräte-Verifizierung für {self.family.child_name} gestartet!**\n"
                        f"*(Anfrage von Gerät `{session.other_device}`)*\n\n"
                        f"**Vergleiche diese 7 Emojis mit Element:**\n"
                        f"{session.formatted_emojis()}\n\n"
                        f"*(Falls Zahlen angezeigt werden: `{session.formatted_decimals()}`)*\n\n"
                        f"👉 Wenn alle Emojis übereinstimmen:\n"
                        f"1. Tippe in Element auf **„Stimmen überein“**\n"
                        f"2. Schreibe hier **`!verify`**\n\n"
                        f"*(Zum Abbrechen: `!verify cancel`)*"
                    )
                    await self.bot_service.send_parent_message(self.family, msg)
            elif isinstance(event, KeyVerificationMac):
                session, completed = await self.sas_verifier.handle_mac(event)
                if completed and session:
                    self._observer_verified_cache = True
                    logger.info(
                        "[%s] Geräte-Verifizierung erfolgreich abgeschlossen mit %s!",
                        self.family.family_id,
                        session.other_device,
                    )
                    await self.bot_service.send_parent_message(
                        self.family,
                        f"✅ **Geräte-Verifizierung erfolgreich abgeschlossen!**\n"
                        f"Der `Child Safety Observer` (`{self.client.device_id}`) ist jetzt von **{self.family.child_name}s** Account (`{session.other_device}`) verifiziert und per Cross-Signing signiert.",
                    )
            elif isinstance(event, KeyVerificationCancel):
                cancel_info = await self.sas_verifier.handle_cancel(event)
                if cancel_info:
                    code, reason = cancel_info
                    await self.bot_service.send_parent_message(
                        self.family,
                        f"⚠️ **Geräte-Verifizierung abgebrochen:** `{code}` ({reason})",
                    )
        except Exception as exc:  # noqa: BLE001
            logger.error("[%s] Fehler bei SAS-Verifizierung: %s", self.family.family_id, exc)

    def get_or_create_buffer(self, room_id: str) -> RoomMessageBuffer:
        if room_id not in self.buffers:
            self.buffers[room_id] = RoomMessageBuffer(
                room_id=room_id,
                child_user_id=self.family.child.user_id,
                child_label="Kind",
                max_context_messages=self.app_config.analysis.context_window_messages,
            )
        return self.buffers[room_id]

    async def authenticate(self) -> None:
        """Logs in or restores the access token for the child observer client."""
        await self.bot_service.authenticate_client(
            client=self.client,
            account_cfg=self.family.child,
            kv_prefix=f"child_{self.family.family_id}",
        )
        logger.info(
            "[%s] Child-Observer bereit für %s (Device: %s)",
            self.family.family_id,
            self.client.user_id,
            self.client.device_id,
        )

    def _trust_all_room_devices(self, room: MatrixRoom) -> None:
        """
        Ensures olm devices in the room are marked as trusted in the local olm store so
        room key sharing and decryption work smoothly with matrix_bridges_self_sign_enabled.
        """
        if not self.client.olm:
            return
        for user_id in room.users:
            device_store = self.client.olm.device_store
            for device in device_store.active_user_devices(user_id):
                if not device.verified and not device.ignored:
                    self.client.verify_device(device)

    def classify_matrix_room(self, room: MatrixRoom) -> BridgedRoomInfo:
        members = {
            uid: (member.display_name or uid)
            for uid, member in room.users.items()
        }
        return self.bridge_detector.inspect_room(
            room_id=room.room_id,
            room_display_name=room.display_name or room.name or room.room_id,
            members=members,
            child_user_id=self.family.child.user_id,
        )

    async def check_and_notify_new_rooms(self, is_initial_boot: bool = False) -> None:
        """Checks all currently joined rooms of the child and alerts parents on newly discovered ones."""
        # matrix-nio does not prune departed/deleted rooms from client.rooms on sync.
        # Cross-check against Synapse's authoritative /joined_rooms list so deleted rooms never linger.
        try:
            joined_resp = await self.client.joined_rooms()
            if isinstance(joined_resp, JoinedRoomsResponse):
                joined_set = set(joined_resp.rooms)
                for stale_rid in list(self.client.rooms.keys()):
                    if stale_rid not in joined_set:
                        self.client.rooms.pop(stale_rid, None)
                        self.buffers.pop(stale_rid, None)
        except Exception as exc:  # noqa: BLE001
            logger.debug("[%s] Konnte /joined_rooms nicht abfragen: %s", self.family.family_id, exc)

        existing_known = await self.state.list_known_rooms(self.family.family_id)
        is_very_first_boot = is_initial_boot and len(existing_known) == 0
        in_grace_window = await self.bot_service.is_in_initial_sync_grace(self.family.family_id)
        active_bridged_room_ids: List[str] = []

        for room_id, room in list(self.client.rooms.items()):
            # Never monitor the parent alert room itself
            if room_id == self.parent_room_id:
                continue

            self._trust_all_room_devices(room)
            info = self.classify_matrix_room(room)

            if self.app_config.bridges.only_monitor_bridged_rooms and not info.is_bridged:
                continue

            # Ignore pure technical admin rooms where only the child and @whatsappbot exist without any contact ghost
            if (
                info.is_bridged
                and len(info.ghost_members) == 0
                and info.total_member_count <= 1
            ):
                continue

            active_bridged_room_ids.append(room_id)

            is_new = await self.state.register_room(
                room_id=room_id,
                family_id=self.family.family_id,
                child_user_id=self.family.child.user_id,
                display_name=info.display_name,
                bridge_network=info.bridge_network,
                is_group_chat=info.is_group_chat,
            )
            await self.bot_service.sync_room_to_pg(
                family_id=self.family.family_id,
                room_id=room_id,
                display_name=info.display_name,
                bridge_network=info.bridge_network,
                is_group_chat=info.is_group_chat,
            )

            if is_new and not is_very_first_boot and not in_grace_window:
                await self.send_new_room_notification(info)
            elif is_new and in_grace_window:
                logger.info(
                    "[%s] Initial-Sync-Kulanzzeit: bestehender Chat '%s' still registriert (keine Neuer-Chat-Mail).",
                    self.family.family_id,
                    info.display_name,
                )

        # Remove departed/deleted rooms from PostgreSQL so reconnected rooms never appear twice in the Dashboard
        await self.bot_service.prune_stale_pg_rooms(self.family.family_id, active_bridged_room_ids)

        if is_very_first_boot:
            known_now = await self.state.list_known_rooms(self.family.family_id)
            logger.info(
                "[%s] Erster Start: %d bestehende Bridge-Räume als Baseline registriert.",
                self.family.family_id,
                len(known_now),
            )

    async def send_new_room_notification(self, info: BridgedRoomInfo) -> None:
        """Sends an immediate notification to parents when the child opens/joins a new chat or group."""
        icon = "👥" if info.is_group_chat else "💬"
        participants_preview = ", ".join(info.ghost_display_names[:8]) or "Noch keine Details"
        if len(info.ghost_display_names) > 8:
            participants_preview += f" (+{len(info.ghost_display_names) - 8} weitere)"

        msg = (
            f"{icon} **Neuer {info.chat_type_label_de} erkannt ({self.family.child_name})**\n\n"
            f"• **Name / Kontakt:** {info.display_name}\n"
            f"• **Typ:** {info.chat_type_label_de}\n"
            f"• **Teilnehmerzahl:** {info.total_member_count}\n"
            f"• **Erkannte Kontakte:** {participants_preview}\n"
            f"• **Zeitpunkt:** {datetime.now(timezone.utc).strftime('%d.%m.%Y %H:%M UTC')}\n\n"
            f"💡 *Tipp: Falls das ein Familienmitglied oder vertrauter Kontakt ist, kannst du ihn im Dashboard auf eywa.chat oder mit `!trust {info.display_name}` als vertrauenswürdig markieren.*"
        )
        await self.bot_service.send_parent_message(self.family, msg)
        metrics.inc_new_room_notification()
        if self.family.parent_email and self.bot_service.emailer.enabled:
            sent = await self.bot_service.emailer.send_new_room_email(
                to_email=self.family.parent_email,
                child_name=self.family.child_name,
                info=info,
                language=self.family.language,
            )
            metrics.inc_email_sent("new_room", bool(sent))

    async def on_message_event(self, room: MatrixRoom, event: RoomMessageText | RoomMessageMedia) -> None:
        """Buffers incoming decrypted text/media messages in RAM for periodic safety analysis."""
        if not self.initial_sync_completed:
            return
        if room.room_id == self.parent_room_id:
            return
        if self.bridge_detector.is_bridge_bot(event.sender):
            return

        info = self.classify_matrix_room(room)
        if self.app_config.bridges.only_monitor_bridged_rooms and not info.is_bridged:
            return

        # Make sure the room is registered (and notify parents if it just got its first ghost contact)
        if len(info.ghost_members) > 0 or not info.is_bridged:
            is_new = await self.state.register_room(
                room_id=room.room_id,
                family_id=self.family.family_id,
                child_user_id=self.family.child.user_id,
                display_name=info.display_name,
                bridge_network=info.bridge_network,
                is_group_chat=info.is_group_chat,
            )
            await self.bot_service.sync_room_to_pg(
                family_id=self.family.family_id,
                room_id=room.room_id,
                display_name=info.display_name,
                bridge_network=info.bridge_network,
                is_group_chat=info.is_group_chat,
            )
            if is_new:
                if not await self.bot_service.is_in_initial_sync_grace(self.family.family_id):
                    await self.send_new_room_notification(info)
                else:
                    logger.info(
                        "[%s] Initial-Sync-Kulanzzeit: bestehender Chat '%s' still registriert.",
                        self.family.family_id,
                        info.display_name,
                    )

        sender_name = room.user_name(event.sender) or event.sender
        ts = datetime.fromtimestamp(event.server_timestamp / 1000.0, tz=timezone.utc)

        text_body = getattr(event, "body", "") or ""
        media_type: Optional[str] = None
        if isinstance(event, RoomMessageImage):
            media_type = "Bild"
        elif isinstance(event, RoomMessageAudio):
            media_type = "Sprachnachricht/Audio"
        elif isinstance(event, RoomMessageVideo):
            media_type = "Video"
        elif isinstance(event, RoomMessageFile):
            media_type = "Datei"

        buf = self.get_or_create_buffer(room.room_id)
        buf.add_message(
            event_id=event.event_id,
            sender_id=event.sender,
            sender_display_name=sender_name,
            text=text_body,
            timestamp=ts,
            media_type=media_type,
        )
        metrics.inc_message_received()

        if buf.should_trigger_scan(
            batch_threshold=self.app_config.analysis.batch_message_threshold,
            max_wait_seconds=self.app_config.analysis.max_wait_seconds,
        ):
            asyncio.create_task(self.run_room_safety_scan(room.room_id, force=False))

    async def on_megolm_undecrypted(self, room: MatrixRoom, event: MegolmEvent) -> None:
        """Requests missing Megolm room keys from other devices if an event could not be decrypted yet."""
        if not self.initial_sync_completed:
            return
        logger.debug(
            "[%s] Megolm-Nachricht in %s noch nicht entschlüsselbar (session_id=%s) - fordere Room-Key an.",
            self.family.family_id,
            room.room_id,
            getattr(event, "session_id", "?"),
        )
        try:
            await self.client.request_room_key(event)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Room-Key-Request bereits gesendet oder fehlgeschlagen: %s", exc)

    async def run_room_safety_scan(self, room_id: str, force: bool = False) -> Optional[SafetyAnalysisResult]:
        """Runs the Gemini safety check on a room's in-memory buffer."""
        if room_id not in self._scan_locks:
            self._scan_locks[room_id] = asyncio.Lock()

        if self._scan_locks[room_id].locked() and not force:
            return None

        async with self._scan_locks[room_id]:
            buf = self.get_or_create_buffer(room_id)
            if buf.unscanned_count == 0 and not force:
                return None

            if not force and await self.bot_service.is_room_trusted(self.family.family_id, room_id):
                logger.debug(
                    "[%s] Raum %s ist als vertrauenswürdig markiert — überspringe automatischen Scan.",
                    self.family.family_id,
                    room_id,
                )
                buf.mark_scanned(clear_context=False)
                return None

            cooldown_days = self.app_config.analysis.alert_cooldown_days
            if not force and cooldown_days > 0:
                cooldown_until = await self.state.get_room_alert_cooldown_until(
                    self.family.family_id,
                    room_id,
                    cooldown_days,
                )
                if cooldown_until is not None:
                    logger.info(
                        "[%s] Automatische Warnung für Raum %s ist bis %s pausiert (%d Tage Cooldown) — überspringe Scan.",
                        self.family.family_id,
                        room_id,
                        cooldown_until.strftime("%d.%m.%Y %H:%M UTC"),
                        cooldown_days,
                    )
                    buf.mark_scanned(clear_context=False)
                    return None

            unscanned_at_start = buf.unscanned_count
            transcript, count = buf.format_anonymized_transcript()
            if not transcript or count == 0:
                return None

            room = self.client.rooms.get(room_id)
            info = (
                self.classify_matrix_room(room)
                if room
                else BridgedRoomInfo(
                    room_id=room_id,
                    display_name=room_id,
                    is_bridged=True,
                    bridge_network="WhatsApp",
                    is_group_chat=False,
                )
            )

            logger.info(
                "[%s] Starte KI-Sicherheitsprüfung für Raum '%s' (%d Nachrichten im Sliding-Window)...",
                self.family.family_id,
                info.display_name,
                count,
            )

            t0 = time.monotonic()
            try:
                result = await self.analyzer.analyze_chat_window(
                    anonymized_transcript=transcript,
                    room_type_label=info.chat_type_label_de,
                    child_age=self.family.child_age,
                    language=self.family.language,
                )
                metrics.record_ai_scan(ok=True, message_count=count, duration_seconds=time.monotonic() - t0)
            except Exception as exc:  # noqa: BLE001
                metrics.record_ai_scan(ok=False, message_count=count, duration_seconds=time.monotonic() - t0)
                logger.error(
                    "Fehler bei der Gemini-Sicherheitsanalyse (model=%s) für %s: %s",
                    self.app_config.gemini.model,
                    room_id,
                    exc,
                    exc_info=True,
                )
                return None

            min_sev = SeverityLevel(self.app_config.analysis.min_alert_severity.lower())
            found_sev = SeverityLevel(result.severity.lower())

            if not result.is_safe and found_sev.rank >= min_sev.rank:
                buf.mark_scanned(clear_context=True)
                await self.state.set_room_alert_timestamp(self.family.family_id, room_id)
                await self.send_safety_alert(info, result)
            else:
                buf.mark_scanned(clear_context=False, scanned_unscanned=unscanned_at_start)
                logger.info(
                    "[%s] Sicherheitsprüfung für '%s' unauffällig (is_safe=%s, severity=%s).",
                    self.family.family_id,
                    info.display_name,
                    result.is_safe,
                    result.severity,
                )

            return result

    async def send_safety_alert(self, info: BridgedRoomInfo, result: SafetyAnalysisResult) -> None:
        """Sends a formatted safety alert with 1-3 short evidence excerpts to the parents."""
        sev_icons = {
            "low": "🟡 Niedrig",
            "medium": "🟠 Mittel",
            "high": "🔴 Hoch",
            "critical": "🚨 KRITISCH",
        }
        sev_label = sev_icons.get(result.severity, result.severity.upper())

        cat_labels = []
        for cat in result.categories:
            try:
                cat_labels.append(RiskCategory(cat).label_de)
            except ValueError:
                cat_labels.append(cat)
        categories_str = ", ".join(cat_labels) or "Auffälliger Inhalt"

        excerpts_lines = []
        for ex in result.excerpts[:3]:
            excerpts_lines.append(
                f"  > **{ex.anonymized_sender}:** „{ex.excerpt}“\n"
                f"  > *(Grund: {ex.reason})*"
            )
        excerpts_block = "\n\n".join(excerpts_lines) or "*(Keine wörtlichen Auszüge beigefügt)*"

        cooldown_days = self.app_config.analysis.alert_cooldown_days
        cooldown_note = (
            f"\n\n🔕 *Hinweis: Automatische Warnungen für diesen Chat sind jetzt für {cooldown_days} Tage pausiert (du kannst jederzeit manuell mit `!scan` prüfen).*"
            if cooldown_days > 0
            else ""
        )

        msg = (
            f"🚨 **Jugendschutz-Warnung für {self.family.child_name}**\n\n"
            f"• **Chat / Raum:** {info.display_name} ({info.chat_type_label_de})\n"
            f"• **Schweregrad:** {sev_label}\n"
            f"• **Kategorie(n):** {categories_str}\n\n"
            f"**KI-Einschätzung:**\n{result.summary_de}\n\n"
            f"**Relevante Textauszüge (Belege):**\n{excerpts_block}\n\n"
            f"💡 **Empfehlung für Eltern:**\n{result.parent_advice_de}"
            f"{cooldown_note}"
        )
        await self.bot_service.send_parent_message(self.family, msg)
        metrics.inc_alert_sent(result.severity)
        if self.family.parent_email and self.bot_service.emailer.enabled:
            sent = await self.bot_service.emailer.send_safety_alert_email(
                to_email=self.family.parent_email,
                child_name=self.family.child_name,
                info=info,
                result=result,
                cooldown_days=cooldown_days,
                language=self.family.language,
            )
            metrics.inc_email_sent("alert", bool(sent))

    async def fetch_recent_room_messages_anonymized(
        self,
        room_id: str,
        limit: int = 40,
    ) -> tuple[str, int, int]:
        """
        Fetches recent messages from a room (combining RAM buffer or Matrix room history if available),
        actively requests missing historical Megolm session keys from the child's verified devices/bridge,
        and returns (anonymized_transcript, decrypted_count, undecrypted_count).
        """
        buf = self.get_or_create_buffer(room_id)
        room = self.client.rooms.get(room_id)
        undecrypted_count = 0

        # Fetch last N messages via Matrix RoomMessages API if the RAM buffer has fewer messages
        if buf.total_buffered < limit and self.client.next_batch:
            try:
                resp = await self.client.room_messages(
                    room_id=room_id,
                    start=self.client.next_batch,
                    limit=limit,
                )
                if isinstance(resp, RoomMessagesResponse):
                    requested_sessions: set[str] = set()
                    # First pass: check if any historical Megolm events lack keys and request them
                    for ev in resp.chunk:
                        if isinstance(ev, MegolmEvent) and self.client.olm:
                            try:
                                self.client.decrypt_event(ev)
                            except Exception:  # noqa: BLE001
                                sess_id = getattr(ev, "session_id", "")
                                if sess_id and sess_id not in requested_sessions:
                                    requested_sessions.add(sess_id)
                                    try:
                                        await self.client.request_room_key(ev)
                                    except Exception:  # noqa: BLE001
                                        pass

                    # If we requested missing historical keys, wait briefly and sync to receive forwarded to-device keys
                    if requested_sessions:
                        logger.info(
                            "[%s] %d fehlende historische Megolm-Session-Keys für %s angefordert, warte auf Key-Forwarding...",
                            self.family.family_id,
                            len(requested_sessions),
                            room_id,
                        )
                        await asyncio.sleep(3.5)
                        await self.client.sync(timeout=3000, full_state=False)

                    temp_messages: List[EphemeralMessage] = []
                    for ev in reversed(resp.chunk):
                        if isinstance(ev, MegolmEvent) and self.client.olm:
                            try:
                                decrypted = self.client.decrypt_event(ev)
                                if decrypted:
                                    ev = decrypted
                                else:
                                    undecrypted_count += 1
                                    continue
                            except Exception:  # noqa: BLE001
                                undecrypted_count += 1
                                continue
                        body = getattr(ev, "body", None)
                        if not body or self.bridge_detector.is_bridge_bot(ev.sender):
                            continue
                        sender_name = (
                            room.user_name(ev.sender) if room else None
                        ) or ev.sender
                        ts = datetime.fromtimestamp(
                            ev.server_timestamp / 1000.0, tz=timezone.utc
                        )
                        temp_messages.append(
                            EphemeralMessage(
                                event_id=ev.event_id,
                                sender_id=ev.sender,
                                sender_display_name=sender_name,
                                text=body,
                                timestamp=ts,
                                is_child=(ev.sender == self.family.child.user_id),
                            )
                        )
                    if temp_messages:
                        transcript, count = buf.format_anonymized_transcript(messages=temp_messages)
                        return transcript, count, undecrypted_count
            except Exception as exc:  # noqa: BLE001
                logger.warning("Konnte History für Raum %s nicht abrufen, nutze RAM-Puffer: %s", room_id, exc)

        transcript, count = buf.format_anonymized_transcript()
        return transcript, count, undecrypted_count


class MatrixGuardianService:
    """
    Main orchestrator managing the Guardian Bot client (for parent communication)
    and one or more FamilyObserver clients (for child safety monitoring).
    """

    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self.data_dir = Path(config.storage.data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)

        self.state = StateStore(self.data_dir / "guardian_state.db")
        self.pg_pool = None
        self.emailer = EmailNotifier.from_env()
        if self.emailer.enabled:
            logger.info("SMTP E-Mail-Benachrichtigungen aktiviert (%s:%d).", self.emailer.host, self.emailer.port)
        self.bridge_detector = BridgeDetector(config.bridges)
        self.analyzer = GeminiSafetyAnalyzer(config.gemini)

        bot_crypto_dir = self.data_dir / "crypto_store" / "guardian_bot"
        bot_crypto_dir.mkdir(parents=True, exist_ok=True)

        bot_client_cfg = AsyncClientConfig(
            max_limit_exceeded=0,
            max_timeouts=0,
            store_sync_tokens=True,
            encryption_enabled=True,
        )
        self.bot_client = AsyncClient(
            homeserver=config.homeserver.url,
            user=config.guardian_bot.user_id,
            device_id=config.guardian_bot.device_id or "GUARDIANBOT01",
            store_path=str(bot_crypto_dir),
            config=bot_client_cfg,
        )

        self.observers: Dict[str, FamilyObserver] = {
            fam.family_id: FamilyObserver(
                app_config=config,
                family_config=fam,
                state_store=self.state,
                bridge_detector=self.bridge_detector,
                analyzer=self.analyzer,
                guardian_bot_service=self,
            )
            for fam in config.families
        }
        self._bot_initial_sync_done = False
        self._stopping = False

    async def is_in_initial_sync_grace(self, family_id: str, grace_seconds: int = 180) -> bool:
        """
        Returns True while a child is within the initial WhatsApp history-sync window
        (e.g. 3 minutes after QR pairing), so pre-existing WhatsApp chats are registered
        silently without flooding parents with 'new chat' emails.
        """
        if not self.pg_pool:
            return False
        try:
            row = await self.pg_pool.fetchrow(
                "SELECT whatsapp_connected, whatsapp_connected_at FROM children WHERE id = $1",
                family_id,
            )
            if not row:
                return False
            connected_at = row["whatsapp_connected_at"]
            if connected_at is None:
                # QR pairing in progress (not yet marked complete) -> suppress history-sync flood
                return not bool(row["whatsapp_connected"])
            elapsed = (datetime.now(timezone.utc) - connected_at).total_seconds()
            return elapsed < grace_seconds
        except Exception as exc:  # noqa: BLE001
            logger.debug("Fehler bei Initial-Sync-Kulanzprüfung für %s: %s", family_id, exc)
            return False

    async def prune_stale_pg_rooms(self, family_id: str, active_room_ids: List[str]) -> None:
        """Removes departed/deleted rooms from PostgreSQL family_rooms to prevent duplicates after reconnect."""
        if not self.pg_pool:
            return
        try:
            if active_room_ids:
                await self.pg_pool.execute(
                    """
                    DELETE FROM family_rooms
                    WHERE family_id = $1 AND NOT (room_id = ANY($2::text[]))
                    """,
                    family_id,
                    active_room_ids,
                )
            else:
                await self.pg_pool.execute(
                    "DELETE FROM family_rooms WHERE family_id = $1",
                    family_id,
                )
        except Exception as exc:  # noqa: BLE001
            logger.debug("Fehler beim Bereinigen alter family_rooms für %s: %s", family_id, exc)

    async def sync_room_to_pg(
        self,
        family_id: str,
        room_id: str,
        display_name: str,
        bridge_network: str,
        is_group_chat: bool,
    ) -> None:
        """Upserts room metadata into PostgreSQL family_rooms so the web dashboard can display it."""
        if not self.pg_pool:
            return
        try:
            restored_trust = bool(
                await self.pg_pool.fetchval(
                    """
                    SELECT TRUE FROM trusted_room_names
                    WHERE family_id = $1 AND display_name = $2 AND is_group_chat = $3
                    """,
                    family_id,
                    display_name,
                    is_group_chat,
                )
            )
            await self.pg_pool.execute(
                """
                INSERT INTO family_rooms (
                    family_id, room_id, display_name, bridge_network, is_group_chat, is_trusted
                )
                VALUES ($1, $2, $3, $4, $5, $6)
                ON CONFLICT (family_id, room_id) DO UPDATE
                SET display_name = EXCLUDED.display_name,
                    bridge_network = EXCLUDED.bridge_network,
                    is_group_chat = EXCLUDED.is_group_chat
                """,
                family_id,
                room_id,
                display_name,
                bridge_network,
                is_group_chat,
                restored_trust,
            )
            if restored_trust:
                await self.state.set_room_trusted(family_id, room_id, True)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Konnte Raum %s nicht nach PostgreSQL syncen: %s", room_id, exc)

    async def is_room_trusted(self, family_id: str, room_id: str) -> bool:
        """Checks whether a room is marked as trusted (either in PostgreSQL or local SQLite)."""
        if self.pg_pool:
            try:
                row = await self.pg_pool.fetchrow(
                    "SELECT is_trusted FROM family_rooms WHERE family_id = $1 AND room_id = $2",
                    family_id,
                    room_id,
                )
                if row is not None:
                    return bool(row["is_trusted"])
            except Exception as exc:  # noqa: BLE001
                logger.debug("Fehler beim Lesen von family_rooms.is_trusted: %s", exc)
        return await self.state.is_room_trusted(family_id, room_id)

    async def set_room_trusted(self, family_id: str, room_id: str, trusted: bool) -> None:
        """Marks or unmarks a room as trusted in both SQLite and PostgreSQL."""
        await self.state.set_room_trusted(family_id, room_id, trusted)
        if self.pg_pool:
            try:
                await self.pg_pool.execute(
                    "UPDATE family_rooms SET is_trusted = $1 WHERE family_id = $2 AND room_id = $3",
                    trusted,
                    family_id,
                    room_id,
                )
            except Exception as exc:  # noqa: BLE001
                logger.debug("Fehler beim Aktualisieren von family_rooms.is_trusted: %s", exc)

    async def authenticate_client(
        self,
        client: AsyncClient,
        account_cfg: MatrixAccountConfig,
        kv_prefix: str,
    ) -> None:
        """Authenticates an AsyncClient using either configured access_token, stored token, or password."""
        token = account_cfg.access_token or await self.state.get_kv(f"{kv_prefix}_access_token")
        device_id = account_cfg.device_id or await self.state.get_kv(f"{kv_prefix}_device_id") or client.device_id

        if token:
            client.restore_login(
                user_id=account_cfg.user_id,
                device_id=device_id,
                access_token=token,
            )
            if client.olm:
                client.load_store()
            return

        if not account_cfg.password:
            raise RuntimeError(
                f"Weder access_token noch password für Account {account_cfg.user_id} konfiguriert!"
            )

        resp = await client.login(
            password=account_cfg.password,
            device_name=account_cfg.device_name,
        )
        if not isinstance(resp, LoginResponse):
            raise RuntimeError(f"Matrix-Login für {account_cfg.user_id} fehlgeschlagen: {resp}")

        await self.state.set_kv(f"{kv_prefix}_access_token", resp.access_token)
        await self.state.set_kv(f"{kv_prefix}_device_id", resp.device_id)
        if client.olm:
            client.load_store()

    async def ensure_parent_alert_room(self, family: FamilyConfig) -> str:
        """Resolves or creates the private control room between the Guardian Bot and the parents."""
        observer = self.observers[family.family_id]
        if observer.parent_room_id:
            return observer.parent_room_id

        stored_room = await self.state.get_kv(f"parent_room_{family.family_id}")
        if stored_room:
            observer.parent_room_id = stored_room
            return stored_room

        resp = await self.bot_client.room_create(
            name=f"🛡️ Jugendschutz-Monitor ({family.child_name})",
            topic="Vertraulicher Eltern-Kontrollraum für Matrix Child Guardian (!help für Befehle)",
            invite=family.parent_user_ids,
            is_direct=True,
        )
        if isinstance(resp, RoomCreateResponse):
            observer.parent_room_id = resp.room_id
            await self.state.set_kv(f"parent_room_{family.family_id}", resp.room_id)
            logger.info(
                "[%s] Neuer Eltern-Kontrollraum erstellt: %s (eingeladen: %s)",
                family.family_id,
                resp.room_id,
                ", ".join(family.parent_user_ids),
            )
            # Sync briefly so matrix-nio registers the newly created room in self.bot_client.rooms
            await self.bot_client.sync(timeout=2000, full_state=False)
            await self.send_parent_message(
                family,
                f"👋 **Willkommen beim Matrix Child Guardian für {family.child_name}!**\n\n"
                f"Dieser Raum informiert dich automatisch, wenn **{family.child_name}** einen neuen WhatsApp-/Bridge-Kontakt oder Gruppenchat öffnet oder wenn die KI (`{self.config.gemini.model}`) ernsthafte Risiken erkennt.\n\n"
                f"Schreibe `!help` für eine Übersicht aller Befehle (z. B. `!rooms` oder `!summary`).",
            )
            return resp.room_id

        raise RuntimeError(f"Konnte Eltern-Kontrollraum nicht erstellen: {resp}")

    async def send_parent_message(self, family: FamilyConfig, markdown_text: str) -> None:
        """Sends a formatted Markdown/HTML message via the Guardian Bot to the family's parent room."""
        room_id = await self.ensure_parent_alert_room(family)
        room = self.bot_client.rooms.get(room_id)
        if room and self.bot_client.olm:
            for uid in room.users:
                for dev in self.bot_client.olm.device_store.active_user_devices(uid):
                    if not dev.verified and not dev.ignored:
                        self.bot_client.verify_device(dev)

        content = {
            "msgtype": "m.text",
            "body": markdown_text,
            "format": "org.matrix.custom.html",
            "formatted_body": _markdown_to_simple_html(markdown_text),
        }
        await self.bot_client.room_send(
            room_id=room_id,
            message_type="m.room.message",
            content=content,
            ignore_unverified_devices=True,
        )

    def _find_family_for_parent(self, sender_id: str, room_id: str) -> Optional[FamilyObserver]:
        for obs in self.observers.values():
            if sender_id in obs.family.parent_user_ids:
                if not obs.parent_room_id or obs.parent_room_id == room_id:
                    return obs
        # Fallback if parent only has one family configured
        for obs in self.observers.values():
            if sender_id in obs.family.parent_user_ids:
                return obs
        return None

    async def on_bot_invite(self, room: MatrixRoom, event: InviteMemberEvent) -> None:
        """Auto-joins invites sent by authorized parent accounts to the Guardian Bot."""
        if event.state_key != self.bot_client.user_id:
            return
        authorized_parents = {
            p for fam in self.config.families for p in fam.parent_user_ids
        }
        if event.sender in authorized_parents:
            logger.info("Guardian-Bot nimmt Raumeinladung von Elternteil %s in %s an.", event.sender, room.room_id)
            res = await self.bot_client.join(room.room_id)
            if isinstance(res, JoinError):
                logger.error("Fehler beim Beitreten zu %s: %s", room.room_id, res)

    async def on_bot_message(self, room: MatrixRoom, event: RoomMessageText) -> None:
        """Handles parent commands (!help, !rooms, !summary, !scan, !status)."""
        if not self._bot_initial_sync_done:
            return
        if event.sender == self.bot_client.user_id:
            return

        body = (event.body or "").strip()
        if not body.startswith("!"):
            return

        observer = self._find_family_for_parent(event.sender, room.room_id)
        if not observer:
            logger.warning("Unautorisierter Befehlsversuch von %s in %s", event.sender, room.room_id)
            return

        # Adopt this room if parent writes from a direct room with the bot
        if not observer.parent_room_id:
            observer.parent_room_id = room.room_id
            await self.state.set_kv(f"parent_room_{observer.family.family_id}", room.room_id)

        parts = body.split()
        cmd = parts[0].lower()
        args = parts[1:]

        if cmd == "!help":
            await self._handle_cmd_help(observer)
        elif cmd == "!rooms":
            await self._handle_cmd_rooms(observer)
        elif cmd == "!summary":
            await self._handle_cmd_summary(observer, args)
        elif cmd == "!scan":
            await self._handle_cmd_scan(observer, args)
        elif cmd == "!trust":
            await self._handle_cmd_trust(observer, args, trusted=True)
        elif cmd == "!untrust":
            await self._handle_cmd_trust(observer, args, trusted=False)
        elif cmd == "!verify":
            await self._handle_cmd_verify(observer, args)
        elif cmd == "!importkeys":
            await self._handle_cmd_import_keys(observer, args)
        elif cmd == "!status":
            await self._handle_cmd_status(observer)
        else:
            await self.send_parent_message(
                observer.family,
                f"❓ Unbekannter Befehl `{cmd}`. Schreibe `!help` für alle verfügbaren Befehle.",
            )

    async def _handle_cmd_help(self, observer: FamilyObserver) -> None:
        msg = (
            f"🛡️ **Matrix Child Guardian – Befehlsübersicht ({observer.family.child_name})**\n\n"
            f"• `!rooms` — Listet alle bekannten WhatsApp-/Bridge-Kontakte und Gruppenchats mit Nummer (`#1`, `#2`, ...) auf.\n"
            f"• `!summary <#Nr oder Name> [Anzahl]` — Erstellt eine **anonymisierte KI-Zusammenfassung** der besprochenen Themen einer Gruppe (z. B. `!summary #1` oder `!summary Klasse 6b 50`).\n"
            f"• `!scan <#Nr oder Name>` — Prüft sofort die aktuell im RAM-Puffer liegenden Nachrichten eines Raums auf Gefahren.\n"
            f"• `!trust <#Nr oder Name>` / `!untrust <#Nr oder Name>` — Markiert vertraute Chats (z. B. Familie) als vertrauenswürdig (keine automatischen Warnungen).\n"
            f"• `!verify [cancel]` — Bestätigt (oder bricht ab) eine laufende Emoji-Geräte-Verifizierung mit dem Element-Client des Kindes.\n"
            f"• `!importkeys <Passwort> [Dateiname]` — Importiert eine aus Element exportierte E2EE-Schlüsseldatei (`/data/element-keys.txt`), um auch alle historischen Nachrichten vor Installation des Guardians zu entschlüsseln.\n"
            f"• `!status` — Zeigt Verbindungs-, E2EE- und KI-Status an.\n"
            f"• `!help` — Zeigt diese Hilfe an.\n\n"
            f"🔒 *Datenschutz-Garantie: Es werden niemals vollständige Chatverläufe angezeigt oder auf der Festplatte gespeichert.*"
        )
        await self.send_parent_message(observer.family, msg)

    async def _handle_cmd_rooms(self, observer: FamilyObserver) -> None:
        await observer.check_and_notify_new_rooms(is_initial_boot=False)
        rooms = await self.state.list_known_rooms(observer.family.family_id)
        if not rooms:
            await self.send_parent_message(
                observer.family,
                f"ℹ️ Aktuell sind noch keine Bridge-Räume für **{observer.family.child_name}** registriert.",
            )
            return

        lines = [f"📋 **Bekannte Chats & Gruppen von {observer.family.child_name}:**\n"]
        for idx, r in enumerate(rooms, start=1):
            icon = "👥 Gruppe" if r.is_group_chat else "💬 Direktchat"
            buf = observer.buffers.get(r.room_id)
            buffered = buf.total_buffered if buf else 0
            unscanned = buf.unscanned_count if buf else 0
            trusted_badge = (
                " · 💚 **Vertrauenswürdig**"
                if await self.is_room_trusted(observer.family.family_id, r.room_id)
                else ""
            )
            lines.append(
                f"**#{idx}** — **{r.display_name}** ({r.bridge_network} {icon}{trusted_badge})\n"
                f"   *Im RAM-Puffer: {buffered} Nachr. ({unscanned} neu)*"
            )

        lines.append(
            "\n💡 *Nutze `!summary #Nr` (z. B. `!summary #1`) für eine anonymisierte Themen-Zusammenfassung einer Gruppe.*"
        )
        await self.send_parent_message(observer.family, "\n".join(lines))

    async def _resolve_room_by_arg(
        self,
        observer: FamilyObserver,
        query: str,
    ) -> Optional[KnownRoomRecord]:
        rooms = await self.state.list_known_rooms(observer.family.family_id)
        if not rooms:
            return None

        cleaned = query.strip()
        if cleaned.startswith("#") and cleaned[1:].isdigit():
            index = int(cleaned[1:]) - 1
            if 0 <= index < len(rooms):
                return rooms[index]
        elif cleaned.isdigit():
            index = int(cleaned) - 1
            if 0 <= index < len(rooms):
                return rooms[index]

        lower_q = cleaned.lower()
        for r in rooms:
            if r.room_id == cleaned or lower_q in r.display_name.lower():
                return r
        return None

    async def _handle_cmd_summary(self, observer: FamilyObserver, args: List[str]) -> None:
        if not args:
            await self.send_parent_message(
                observer.family,
                "⚠️ Bitte gib die Raum-Nummer oder den Gruppennamen an, z. B. `!summary #1` oder `!summary Klasse 6b`.",
            )
            return

        limit = self.config.analysis.default_summary_messages
        if len(args) >= 2 and args[-1].isdigit():
            limit = max(5, min(150, int(args[-1])))
            room_query = " ".join(args[:-1])
        else:
            room_query = " ".join(args)

        target = await self._resolve_room_by_arg(observer, room_query)
        if not target:
            await self.send_parent_message(
                observer.family,
                f"❌ Raum `{room_query}` wurde nicht gefunden. Nutze `!rooms` für eine Liste aller Chats.",
            )
            return

        if not target.is_group_chat:
            await self.send_parent_message(
                observer.family,
                f"🔒 **Privatsphäre-Schutz:** `{target.display_name}` ist ein **1:1 Direktchat**.\n"
                f"Um die Privatsphäre von **{observer.family.child_name}** zu schützen, sind thematische Zusammenfassungen (`!summary`) nur für **Gruppenchats** freigeschaltet. "
                f"(Die automatische Gefahrenprüfung auf Mobbing/Grooming läuft im Hintergrund natürlich trotzdem!)",
            )
            return

        await self.send_parent_message(
            observer.family,
            f"⏳ Erstelle anonymisierte Themen-Zusammenfassung für Gruppe **{target.display_name}** (letzte max. {limit} Nachrichten)...",
        )

        transcript, count, undecrypted_count = await observer.fetch_recent_room_messages_anonymized(
            room_id=target.room_id,
            limit=limit,
        )
        if not transcript or count == 0:
            hint = ""
            if undecrypted_count > 0:
                hint = (
                    f"\n\n🔐 *Hinweis: Es wurden **{undecrypted_count} ältere verschlüsselte Nachrichten** gefunden, die vor dem Start des Guardians gesendet wurden. "
                    f"Ich habe soeben die fehlenden Megolm-Schlüssel bei Maries anderen Geräten angefordert (`m.room_key_request`).*\n"
                    f"👉 *Falls Maries Element-App gerade geöffnet ist, probiere `!summary {room_query}` in 10–20 Sekunden noch einmal – oder exportiere einmalig in Maries Element unter `Einstellungen -> Sicherheit -> E2E-Raumschlüssel exportieren` die Schlüssel nach `/matrix/matrix-guardian/data/element-keys.txt` und rufe `!importkeys <Passwort>` auf.*"
                )
            await self.send_parent_message(
                observer.family,
                f"ℹ️ Für die Gruppe **{target.display_name}** liegen aktuell noch keine entschlüsselten Nachrichten vor.{hint}",
            )
            return

        try:
            summary = await self.analyzer.summarize_group_chat(
                anonymized_transcript=transcript,
                group_name=target.display_name,
                child_age=observer.family.child_age,
                language=observer.family.language,
            )
            metrics.inc_ai_summary(ok=True)
        except Exception as exc:  # noqa: BLE001
            metrics.inc_ai_summary(ok=False)
            logger.error(
                "Fehler bei Gruppen-Zusammenfassung (model=%s): %s",
                self.config.gemini.model,
                exc,
                exc_info=True,
            )
            await self.send_parent_message(
                observer.family,
                f"❌ Fehler bei der KI-Zusammenfassung: `{exc}`",
            )
            return

        topics_bullets = "\n".join(f"• {t}" for t in summary.main_topics_de) or "• Keine spezifischen Themen erkannt"
        safety_footer = ""
        if summary.any_safety_concerns and summary.safety_note_de:
            safety_footer = f"\n\n⚠️ **Sicherheitshinweis der KI:**\n{summary.safety_note_de}"

        msg = (
            f"📊 **Anonymisierte Gruppen-Zusammenfassung: {target.display_name}**\n"
            f"*(Basierend auf {count} anonymisierten Nachrichten)*\n\n"
            f"**Besprochene Hauptthemen:**\n{topics_bullets}\n\n"
            f"**Grundstimmung in der Gruppe:** {summary.overall_mood_de}\n\n"
            f"**Zusammenfassung:**\n{summary.summary_text_de}"
            f"{safety_footer}"
        )
        await self.send_parent_message(observer.family, msg)

    async def _handle_cmd_scan(self, observer: FamilyObserver, args: List[str]) -> None:
        if not args:
            await self.send_parent_message(
                observer.family,
                "⚠️ Bitte gib die Raum-Nummer oder den Namen an, z. B. `!scan #1`.",
            )
            return

        room_query = " ".join(args)
        target = await self._resolve_room_by_arg(observer, room_query)
        if not target:
            await self.send_parent_message(
                observer.family,
                f"❌ Raum `{room_query}` nicht gefunden. Nutze `!rooms` für eine Liste.",
            )
            return

        buf = observer.buffers.get(target.room_id)
        if not buf or buf.total_buffered == 0:
            await self.send_parent_message(
                observer.family,
                f"ℹ️ Im RAM-Puffer für **{target.display_name}** befinden sich aktuell keine Nachrichten zur Prüfung.",
            )
            return

        await self.send_parent_message(
            observer.family,
            f"🔍 Prüfe {buf.total_buffered} gepufferte Nachrichten in **{target.display_name}** mit `{self.config.gemini.model}`...",
        )
        result = await observer.run_room_safety_scan(target.room_id, force=True)
        if result and result.is_safe:
            await self.send_parent_message(
                observer.family,
                f"✅ **Keine Auffälligkeiten in {target.display_name} erkannt.**\n"
                f"*(Schweregrad: {result.severity}, geprüfte Nachrichten im Kontext: {buf.total_buffered})*",
            )

    async def _handle_cmd_trust(self, observer: FamilyObserver, args: List[str], trusted: bool) -> None:
        if not args:
            cmd_name = "!trust" if trusted else "!untrust"
            await self.send_parent_message(
                observer.family,
                f"⚠️ Bitte gib die Raum-Nummer oder den Namen an, z. B. `{cmd_name} #1` oder `{cmd_name} Mama`.",
            )
            return

        room_query = " ".join(args)
        target = await self._resolve_room_by_arg(observer, room_query)
        if not target:
            await self.send_parent_message(
                observer.family,
                f"❌ Raum `{room_query}` nicht gefunden. Nutze `!rooms` für eine Liste.",
            )
            return

        await self.set_room_trusted(observer.family.family_id, target.room_id, trusted)
        if trusted:
            await self.send_parent_message(
                observer.family,
                f"💚 **{target.display_name}** ist jetzt als **vertrauenswürdig** markiert.\n"
                f"Für diesen Chat werden ab sofort keine automatischen KI-Warnungen mehr gesendet (jederzeit wieder aktivierbar mit `!untrust {target.display_name}` oder im Dashboard).",
            )
        else:
            await self.send_parent_message(
                observer.family,
                f"🛡️ **{target.display_name}** wird ab sofort wieder normal durch die KI geschützt.",
            )

    async def _handle_cmd_verify(self, observer: FamilyObserver, args: List[str]) -> None:
        if args and args[0].lower() in ("cancel", "abort", "abbrechen"):
            canceled = await observer.sas_verifier.cancel_latest_session()
            if canceled:
                await self.send_parent_message(
                    observer.family,
                    f"🛑 Verifizierung mit Gerät `{canceled.other_device}` wurde abgebrochen.",
                )
            else:
                await self.send_parent_message(
                    observer.family,
                    "ℹ️ Es läuft aktuell keine aktive Geräte-Verifizierung.",
                )
            return

        session, completed = await observer.sas_verifier.confirm_session()
        if not session:
            await self.send_parent_message(
                observer.family,
                f"ℹ️ Es läuft aktuell keine Emoji-Verifizierung für **{observer.family.child_name}**.\n\n"
                f"**So startest du die Verifizierung:**\n"
                f"1. Öffne Element (X oder Web) auf dem Account von **{observer.family.child_name}** (`{observer.family.child.user_id}`).\n"
                f"2. Gehe zu *Einstellungen → Sitzungen* und wähle **`Child Safety Observer` (`{observer.client.device_id}`)** → **Verifizieren** (per Emojis).\n"
                f"3. Der Guardian schickt dir die 7 Emojis sofort automatisch in diesen Raum – dann bestätigst du hier mit `!verify`.",
            )
            return

        if completed:
            await self.send_parent_message(
                observer.family,
                f"✅ **Geräte-Verifizierung erfolgreich abgeschlossen!**\n"
                f"Der `Child Safety Observer` (`{observer.client.device_id}`) ist jetzt von **{observer.family.child_name}s** Account (`{session.other_device}`) verifiziert und per Cross-Signing signiert.",
            )
        else:
            await self.send_parent_message(
                observer.family,
                f"👍 **Emojis auf Guardian-Seite bestätigt!**\n"
                f"Bitte tippe jetzt noch in Element auf **{observer.family.child_name}s** Gerät auf **„Stimmen überein“**, damit die Verifizierung abgeschlossen wird.",
            )

    async def _handle_cmd_import_keys(self, observer: FamilyObserver, args: List[str]) -> None:
        if not args:
            await self.send_parent_message(
                observer.family,
                "⚠️ **Verwendung:** `!importkeys <Passwort> [Dateiname]`\n\n"
                "So schaltest du auch alle **alten** Nachrichten (vor Installation des Guardians) frei:\n"
                "1. Exportiere in Maries Element (Web/Desktop/App) unter *Einstellungen → Sicherheit → E2E-Raumschlüssel exportieren* die Schlüsseldatei mit einem Passwort.\n"
                "2. Kopiere die Datei auf den Server nach `/matrix/matrix-guardian/data/element-keys.txt`.\n"
                "3. Schreibe hier: `!importkeys DEIN_EXPORT_PASSWORT`",
            )
            return

        passphrase = args[0]
        filename = args[1] if len(args) > 1 else "element-keys.txt"
        key_path = self.data_dir / Path(filename).name

        if not key_path.exists():
            await self.send_parent_message(
                observer.family,
                f"❌ Schlüsseldatei `/data/{key_path.name}` (auf dem Host: `/matrix/matrix-guardian/data/{key_path.name}`) wurde nicht gefunden.",
            )
            return

        try:
            await observer.client.import_keys(str(key_path), passphrase)
            # Delete the exported key file immediately after import for security
            try:
                key_path.unlink()
            except OSError:
                pass
            await self.send_parent_message(
                observer.family,
                f"✅ **Historische E2EE-Raumschlüssel erfolgreich aus `{key_path.name}` importiert!**\n"
                f"*(Die temporäre Export-Datei wurde aus Sicherheitsgründen wieder gelöscht.)*\n\n"
                f"Du kannst jetzt sofort `!summary #Nr` auch für ältere Gruppen-Nachrichten nutzen!",
            )
        except Exception as exc:  # noqa: BLE001
            logger.error("Fehler beim Importieren der Raumschlüssel: %s", exc)
            await self.send_parent_message(
                observer.family,
                f"❌ Fehler beim Importieren der Schlüsseldatei (Passwort falsch oder Datei beschädigt?): `{exc}`",
            )

    async def _handle_cmd_status(self, observer: FamilyObserver) -> None:
        rooms = await self.state.list_known_rooms(observer.family.family_id)
        total_buffered = sum(b.total_buffered for b in observer.buffers.values())
        e2ee_ready = bool(observer.client.olm)
        msg = (
            f"⚙️ **Systemstatus – Matrix Child Guardian**\n\n"
            f"• **Überwachtes Kind:** {observer.family.child_name} (`{observer.family.child.user_id}`)\n"
            f"• **Observer Device-ID:** `{observer.client.device_id}`\n"
            f"• **E2EE / Olm aktiv:** {'✅ Ja' if e2ee_ready else '❌ Nein'}\n"
            f"• **Bekannte Bridge-Chats:** {len(rooms)}\n"
            f"• **Aktuell im RAM gepufferte Nachrichten:** {total_buffered}\n"
            f"• **KI-Modell:** `{self.config.gemini.model}` (`store={self.config.gemini.store_interactions}`)\n"
            f"• **Auto-Scan Schwellenwert:** alle {self.config.analysis.batch_message_threshold} Nachrichten oder {self.config.analysis.max_wait_seconds}s"
        )
        await self.send_parent_message(observer.family, msg)

    async def _periodic_timer_loop(self) -> None:
        """Background task that checks every 30 seconds if any room buffer reached max_wait_seconds."""
        while not self._stopping:
            await asyncio.sleep(30)
            for observer in self.observers.values():
                if not observer.initial_sync_completed:
                    continue
                for room_id, buf in list(observer.buffers.items()):
                    if buf.should_trigger_scan(
                        batch_threshold=self.config.analysis.batch_message_threshold,
                        max_wait_seconds=self.config.analysis.max_wait_seconds,
                    ):
                        await observer.run_room_safety_scan(room_id, force=False)

    async def _run_observer_loop(self, observer: FamilyObserver) -> None:
        """Runs the initial sync and continuous sync loop for a child observer client."""
        await observer.authenticate()

        # Register callbacks
        observer.client.add_event_callback(
            observer.on_message_event,
            (RoomMessageText, RoomMessageMedia),
        )
        observer.client.add_event_callback(
            observer.on_megolm_undecrypted,
            MegolmEvent,
        )
        observer.client.add_to_device_callback(
            observer.on_to_device_event,
            (
                UnknownToDeviceEvent,
                KeyVerificationStart,
                KeyVerificationAccept,
                KeyVerificationKey,
                KeyVerificationMac,
                KeyVerificationCancel,
            ),
        )

        # Initial sync
        sync_resp = await observer.client.sync(timeout=10000, full_state=True)
        if isinstance(sync_resp, SyncResponse):
            if observer.client.should_upload_keys:
                await observer.client.keys_upload()
            await observer.check_and_notify_new_rooms(is_initial_boot=True)
            observer.initial_sync_completed = True
            logger.info("[%s] Initial-Sync abgeschlossen.", observer.family.family_id)

        while not self._stopping:
            try:
                resp = await observer.client.sync(timeout=30000, full_state=False)
                if isinstance(resp, SyncResponse):
                    for left_room_id in list(resp.rooms.leave.keys()):
                        observer.client.rooms.pop(left_room_id, None)
                        observer.buffers.pop(left_room_id, None)
                    if observer.client.should_upload_keys:
                        await observer.client.keys_upload()
                    if observer.client.should_query_keys:
                        await observer.client.keys_query()
                    if observer.client.should_claim_keys:
                        await observer.client.keys_claim(
                            observer.client.get_users_for_key_claiming()
                        )
                    await observer.check_and_notify_new_rooms(is_initial_boot=False)
                    await observer.maybe_auto_request_verification()
            except asyncio.CancelledError:
                break
            except Exception as exc:  # noqa: BLE001
                if self._stopping:
                    logger.info("[%s] Child-Observer Sync-Loop beendet (Shutdown).", observer.family.family_id)
                    break
                logger.error("[%s] Fehler im Child-Observer Sync-Loop: %s", observer.family.family_id, exc)
                await asyncio.sleep(5)

    async def _run_bot_loop(self) -> None:
        """Runs the Guardian Bot sync loop for parent commands and alerts."""
        await self.authenticate_client(
            client=self.bot_client,
            account_cfg=self.config.guardian_bot,
            kv_prefix="guardian_bot",
        )
        logger.info(
            "Guardian-Bot authentifiziert als %s (Device: %s)",
            self.bot_client.user_id,
            self.bot_client.device_id,
        )

        self.bot_client.add_event_callback(self.on_bot_invite, InviteMemberEvent)
        self.bot_client.add_event_callback(self.on_bot_message, RoomMessageText)

        sync_resp = await self.bot_client.sync(timeout=10000, full_state=True)
        if isinstance(sync_resp, SyncResponse):
            if self.bot_client.should_upload_keys:
                await self.bot_client.keys_upload()
            self._bot_initial_sync_done = True

        for fam in self.config.families:
            try:
                await self.ensure_parent_alert_room(fam)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Konnte Eltern-Raum für %s noch nicht initialisieren: %s", fam.family_id, exc)

        while not self._stopping:
            try:
                resp = await self.bot_client.sync(timeout=30000, full_state=False)
                if isinstance(resp, SyncResponse):
                    for left_room_id in list(resp.rooms.leave.keys()):
                        self.bot_client.rooms.pop(left_room_id, None)
                    if self.bot_client.should_upload_keys:
                        await self.bot_client.keys_upload()
                    if self.bot_client.should_query_keys:
                        await self.bot_client.keys_query()
                    if self.bot_client.should_claim_keys:
                        await self.bot_client.keys_claim(
                            self.bot_client.get_users_for_key_claiming()
                        )
            except asyncio.CancelledError:
                break
            except Exception as exc:  # noqa: BLE001
                if self._stopping:
                    logger.info("Guardian-Bot Sync-Loop beendet (Shutdown).")
                    break
                logger.error("Fehler im Guardian-Bot Sync-Loop: %s", exc)
                await asyncio.sleep(5)

    async def start(self) -> None:
        """Initializes SQLite state and runs the bot, all child observers, and timer tasks concurrently."""
        await self.state.initialize()
        tasks = [
            asyncio.create_task(self._run_bot_loop(), name="guardian_bot_loop"),
            asyncio.create_task(self._periodic_timer_loop(), name="periodic_timer_loop"),
        ]
        for fam_id, obs in self.observers.items():
            tasks.append(
                asyncio.create_task(
                    self._run_observer_loop(obs),
                    name=f"observer_{fam_id}",
                )
            )
        await asyncio.gather(*tasks)

    async def stop(self) -> None:
        self._stopping = True
        await self.bot_client.close()
        for obs in self.observers.values():
            await obs.client.close()
