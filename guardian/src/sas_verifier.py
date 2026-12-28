"""Matrix Spec v1.1+ SAS (m.sas.v1) interactive emoji device verification using vodozemac.

Implements the modern to-device verification flow required by Element X / Element Web:
  request -> ready -> start -> accept -> key <-> key -> (emoji comparison) -> mac <-> mac -> done

Why not matrix-nio's built-in Sas?
  matrix-nio 0.26.0 has several incompatibilities with modern Element X (Rust matrix-sdk-crypto):
  1. Does not handle m.key.verification.request / ready / done.
  2. Rejects hkdf-hmac-sha256.v2 (only accepts legacy hkdf-hmac-sha256).
  3. Uses hex instead of unpadded base64 for the SHA-256 commitment.
  4. Mis-slices vodozemac emoji_indices (treats indices as raw bytes).
Using vodozemac.Sas directly (already bundled with matrix-nio[e2e]) ensures 100% compatibility
with Element X's Rust crypto stack.
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
import logging
import secrets
import time
from typing import Any, Dict, List, Optional, Tuple

from nio import (
    AsyncClient,
    KeyVerificationAccept,
    KeyVerificationCancel,
    KeyVerificationKey,
    KeyVerificationMac,
    KeyVerificationStart,
    ToDeviceMessage,
    UnknownToDeviceEvent,
)
import vodozemac

logger = logging.getLogger(__name__)

# Official Matrix Spec SAS v1 emoji table (64 entries, index 0..63) with German labels
SAS_EMOJI_TABLE: List[Tuple[str, str]] = [
    ("🐶", "Hund"),
    ("🐱", "Katze"),
    ("🦁", "Löwe"),
    ("🐎", "Pferd"),
    ("🦄", "Einhorn"),
    ("🐷", "Schwein"),
    ("🐘", "Elefant"),
    ("🐰", "Hase"),
    ("🐼", "Panda"),
    ("🐓", "Hahn"),
    ("🐧", "Pinguin"),
    ("🐢", "Schildkröte"),
    ("🐟", "Fisch"),
    ("🐙", "Oktopus"),
    ("🦋", "Schmetterling"),
    ("🌷", "Blume"),
    ("🌳", "Baum"),
    ("🌵", "Kaktus"),
    ("🍄", "Pilz"),
    ("🌏", "Weltkugel"),
    ("🌙", "Mond"),
    ("☁️", "Wolke"),
    ("🔥", "Feuer"),
    ("🍌", "Banane"),
    ("🍎", "Apfel"),
    ("🍓", "Erdbeere"),
    ("🌽", "Mais"),
    ("🍕", "Pizza"),
    ("🎂", "Kuchen"),
    ("❤️", "Herz"),
    ("😀", "Smiley"),
    ("🤖", "Roboter"),
    ("🎩", "Hut"),
    ("👓", "Brille"),
    ("🔧", "Schraubenschlüssel"),
    ("🎅", "Weihnachtsmann"),
    ("👍", "Daumen hoch"),
    ("☂️", "Regenschirm"),
    ("⌛", "Sanduhr"),
    ("⏰", "Uhr"),
    ("🎁", "Geschenk"),
    ("💡", "Glühbirne"),
    ("📕", "Buch"),
    ("✏️", "Bleistift"),
    ("📎", "Büroklammer"),
    ("✂️", "Schere"),
    ("🔒", "Schloss"),
    ("🔑", "Schlüssel"),
    ("🔨", "Hammer"),
    ("☎️", "Telefon"),
    ("🏁", "Flagge"),
    ("🚂", "Zug"),
    ("🚲", "Fahrrad"),
    ("✈️", "Flugzeug"),
    ("🚀", "Rakete"),
    ("🏆", "Pokal"),
    ("⚽", "Ball"),
    ("🎸", "Gitarre"),
    ("🎺", "Trompete"),
    ("🔔", "Glocke"),
    ("⚓", "Anker"),
    ("🎧", "Kopfhörer"),
    ("📁", "Ordner"),
    ("📌", "Stecknadel"),
]


def canonical_json(obj: Dict[str, Any]) -> str:
    """Matrix canonical JSON serialization."""
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def compute_sas_commitment(own_pubkey_b64: str, start_content: Dict[str, Any]) -> str:
    """Computes unpadded base64(SHA-256(own_pubkey + canonical_json(start_content)))."""
    digest = hashlib.sha256(
        own_pubkey_b64.encode("utf-8") + canonical_json(start_content).encode("utf-8")
    ).digest()
    return base64.b64encode(digest).decode("ascii").rstrip("=")


@dataclass
class SasSession:
    """Tracks the state of one interactive SAS verification transaction."""

    transaction_id: str
    other_user: str
    other_device: str
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    sas: Optional[vodozemac.Sas] = None
    own_pubkey: str = ""
    their_pubkey: str = ""
    established: Optional[vodozemac.EstablishedSas] = None

    chosen_key_agreement: str = "curve25519-hkdf-sha256"
    chosen_mac_method: str = "hkdf-hmac-sha256.v2"
    chosen_sas_methods: List[str] = field(default_factory=lambda: ["emoji", "decimal"])

    emojis: List[Tuple[str, str]] = field(default_factory=list)
    decimals: Tuple[int, ...] = field(default_factory=tuple)

    we_initiated_request: bool = False
    we_started: bool = False
    their_commitment: str = ""
    we_confirmed: bool = False
    we_sent_mac: bool = False
    they_sent_valid_mac: bool = False
    done_sent: bool = False

    def calculate_mac(self, data: str, info: str) -> str:
        assert self.established is not None
        if self.chosen_mac_method == "hkdf-hmac-sha256.v2":
            return self.established.calculate_mac(data, info)
        return self.established.calculate_mac_invalid_base64(data, info)

    def formatted_emojis(self) -> str:
        return "  ·  ".join(f"{icon} {name}" for icon, name in self.emojis)

    def formatted_decimals(self) -> str:
        return " ".join(str(d) for d in self.decimals)


class SasVerificationManager:
    """
    Handles incoming SAS v1 self-verification requests on a child observer AsyncClient
    so Element X / Element Web can cross-sign the Child Safety Observer device.
    """

    def __init__(self, client: AsyncClient, allowed_user_id: str, auto_confirm: bool = True) -> None:
        self.client = client
        self.allowed_user_id = allowed_user_id
        self.auto_confirm = auto_confirm
        self.sessions: Dict[str, SasSession] = {}

    async def initiate_verification(self, target_device: str = "*") -> str:
        """
        Actively sends an m.key.verification.request to-device message to the child's
        Element X / Element Web device(s) so a native verification prompt pops up there.
        """
        tx_id = f"eywa_verify_{secrets.token_hex(8)}"
        session = SasSession(
            transaction_id=tx_id,
            other_user=self.allowed_user_id,
            other_device=target_device,
            we_initiated_request=True,
        )
        self.sessions[tx_id] = session

        req_msg = ToDeviceMessage(
            type="m.key.verification.request",
            recipient=self.allowed_user_id,
            recipient_device=target_device,
            content={
                "from_device": self.client.device_id,
                "methods": ["m.sas.v1"],
                "timestamp": int(time.time() * 1000),
                "transaction_id": tx_id,
            },
        )
        await self.client.to_device(req_msg)
        logger.info(
            "m.key.verification.request aktiv gesendet an %s (%s), tx=%s",
            self.allowed_user_id,
            target_device,
            tx_id,
        )
        return tx_id

    async def _send_start_if_pending(self, tx_id: str) -> None:
        """If the remote client accepted via ready but hasn't sent start within 0.6s, we send start."""
        await asyncio.sleep(0.6)
        session = self.sessions.get(tx_id)
        if not session or session.sas is not None or session.done_sent:
            return
        if not session.other_device or session.other_device == "*":
            return
        await self.send_start(session)

    async def send_start(self, session: SasSession) -> None:
        """Sends m.key.verification.start (m.sas.v1) when we act as the SAS initiator."""
        sas_obj = vodozemac.Sas()
        session.sas = sas_obj
        session.own_pubkey = sas_obj.public_key.to_base64()
        session.we_started = True
        self._clear_nio_outgoing_for_tx(session.transaction_id)

        start_msg = ToDeviceMessage(
            type="m.key.verification.start",
            recipient=session.other_user,
            recipient_device=session.other_device,
            content={
                "from_device": self.client.device_id,
                "transaction_id": session.transaction_id,
                "method": "m.sas.v1",
                "key_agreement_protocols": ["curve25519-hkdf-sha256"],
                "hashes": ["sha256"],
                "message_authentication_codes": ["hkdf-hmac-sha256.v2", "hkdf-hmac-sha256"],
                "short_authentication_string": ["emoji", "decimal"],
            },
        )
        await self.client.to_device(start_msg)
        logger.info(
            "m.key.verification.start gesendet an %s (%s), tx=%s",
            session.other_user,
            session.other_device,
            session.transaction_id,
        )

    def get_latest_active_session(self) -> Optional[SasSession]:
        """Returns the most recent SAS session waiting for user confirmation."""
        candidates = [
            s for s in self.sessions.values()
            if s.established is not None and not s.done_sent
        ]
        if not candidates:
            return None
        candidates.sort(key=lambda s: s.created_at, reverse=True)
        return candidates[0]

    def _get_olm_device(self, user_id: str, device_id: str):
        """Safely looks up an OlmDevice in matrix-nio's DeviceStore (which supports [] but not .get())."""
        if not self.client.olm:
            return None
        try:
            return self.client.olm.device_store[user_id].get(device_id)
        except KeyError:
            return None

    def _clear_nio_outgoing_for_tx(self, tx_id: str) -> None:
        """Removes any conflicting to-device messages queued by matrix-nio's legacy Sas."""
        if not self.client.olm:
            return
        self.client.olm.outgoing_to_device_messages = [
            m
            for m in self.client.olm.outgoing_to_device_messages
            if m.content.get("transaction_id") != tx_id
        ]
        self.client.olm.key_verifications.pop(tx_id, None)

    async def handle_unknown_to_device(self, event: UnknownToDeviceEvent) -> Optional[str]:
        """Handles m.key.verification.request and m.key.verification.done events."""
        source = event.source or {}
        ev_type = source.get("type")
        content = source.get("content") or {}

        if event.sender != self.allowed_user_id:
            return None

        if ev_type == "m.key.verification.request":
            # IMPORTANT: Never answer incoming m.key.verification.request broadcasts!
            # When a user adds a 2nd Element X device and taps "Verify with another device",
            # Element X broadcasts m.key.verification.request to '*'. Because the Observer
            # does NOT hold the account's private self_signing key, replying 'ready' would
            # hijack the handshake from Element X #1 and leave Element X #2 unsigned.
            # Verification of the Observer itself is ALWAYS initiated by the Observer via
            # initiate_verification() (auto on first login or via Dashboard button).
            logger.debug(
                "Ignoriere eingehende m.key.verification.request von %s (%s), tx=%s (überlasse echten Element-Geräten).",
                event.sender,
                content.get("from_device"),
                content.get("transaction_id"),
            )
            return None

        if ev_type == "m.key.verification.ready":
            tx_id = content.get("transaction_id")
            from_device = content.get("from_device")
            methods = content.get("methods") or []
            session = self.sessions.get(tx_id) if tx_id else None
            if not session or not from_device or "m.sas.v1" not in methods:
                return None

            logger.info(
                "m.key.verification.ready empfangen von %s (%s), tx=%s",
                event.sender,
                from_device,
                tx_id,
            )
            session.other_device = from_device
            asyncio.create_task(self._send_start_if_pending(tx_id))
            return None

        if ev_type == "m.key.verification.done":
            tx_id = content.get("transaction_id")
            session = self.sessions.get(tx_id) if tx_id else None
            if session:
                logger.info("m.key.verification.done empfangen für tx=%s", tx_id)
                if session.we_sent_mac and not session.done_sent:
                    await self._send_done(session)
                self.sessions.pop(tx_id, None)
            return None

        return None

    async def handle_start(self, event: KeyVerificationStart) -> Optional[str]:
        """Handles m.key.verification.start and replies with m.key.verification.accept."""
        if event.sender != self.allowed_user_id:
            return None

        tx_id = event.transaction_id
        session = self.sessions.get(tx_id)
        if not session:
            # Only participate in verification transactions initiated by our Observer
            return None
        self._clear_nio_outgoing_for_tx(tx_id)

        content = (event.source or {}).get("content") or {}
        from_device = content.get("from_device") or event.from_device
        ka_protocols = content.get("key_agreement_protocols") or []
        hashes = content.get("hashes") or []
        mac_methods = content.get("message_authentication_codes") or []
        sas_methods = content.get("short_authentication_string") or []

        if "sha256" not in hashes:
            await self._send_cancel(event.sender, from_device, tx_id, "m.unknown_method", "Unsupported hash")
            return None

        if "curve25519-hkdf-sha256" in ka_protocols:
            chosen_ka = "curve25519-hkdf-sha256"
        elif "curve25519" in ka_protocols:
            chosen_ka = "curve25519"
        else:
            await self._send_cancel(event.sender, from_device, tx_id, "m.unknown_method", "Unsupported key agreement")
            return None

        if "hkdf-hmac-sha256.v2" in mac_methods:
            chosen_mac = "hkdf-hmac-sha256.v2"
        elif "hkdf-hmac-sha256" in mac_methods:
            chosen_mac = "hkdf-hmac-sha256"
        else:
            await self._send_cancel(event.sender, from_device, tx_id, "m.unknown_method", "Unsupported MAC method")
            return None

        chosen_sas = [m for m in ("emoji", "decimal") if m in sas_methods]
        if not chosen_sas:
            await self._send_cancel(event.sender, from_device, tx_id, "m.unknown_method", "Unsupported SAS")
            return None

        session = self.sessions.get(tx_id)
        if session and session.we_started and self.client.device_id and self.client.device_id < from_device:
            # Matrix spec tie-breaker: same user, lexicographically smaller device_id keeps its start
            logger.info("SAS start tie-breaker: unser device_id (%s) < %s, behalte eigenen start (tx=%s)", self.client.device_id, from_device, tx_id)
            return None

        sas_obj = vodozemac.Sas()
        own_pubkey = sas_obj.public_key.to_base64()
        commitment = compute_sas_commitment(own_pubkey, content)

        session = session or SasSession(
            transaction_id=tx_id,
            other_user=event.sender,
            other_device=from_device,
        )
        session.other_device = from_device
        session.we_started = False
        session.sas = sas_obj
        session.own_pubkey = own_pubkey
        session.chosen_key_agreement = chosen_ka
        session.chosen_mac_method = chosen_mac
        session.chosen_sas_methods = chosen_sas
        self.sessions[tx_id] = session

        accept_msg = ToDeviceMessage(
            type="m.key.verification.accept",
            recipient=event.sender,
            recipient_device=from_device,
            content={
                "transaction_id": tx_id,
                "method": "m.sas.v1",
                "key_agreement_protocol": chosen_ka,
                "hash": "sha256",
                "message_authentication_code": chosen_mac,
                "short_authentication_string": chosen_sas,
                "commitment": commitment,
            },
        )
        await self.client.to_device(accept_msg)
        logger.info(
            "m.key.verification.accept gesendet (ka=%s, mac=%s) an %s (%s), tx=%s",
            chosen_ka,
            chosen_mac,
            event.sender,
            from_device,
            tx_id,
        )
        return None

    async def handle_accept(self, event: KeyVerificationAccept) -> Optional[str]:
        """Handles m.key.verification.accept when we sent start, and sends our ephemeral Curve25519 key."""
        if event.sender != self.allowed_user_id:
            return None

        tx_id = event.transaction_id
        session = self.sessions.get(tx_id)
        if not session:
            # Only participate in verification transactions initiated by our Observer
            return None
        self._clear_nio_outgoing_for_tx(tx_id)
        session = self.sessions.get(tx_id)
        if not session or not session.we_started or not session.sas:
            return None

        content = (event.source or {}).get("content") or {}
        session.chosen_key_agreement = content.get("key_agreement_protocol") or "curve25519-hkdf-sha256"
        session.chosen_mac_method = content.get("message_authentication_code") or "hkdf-hmac-sha256.v2"
        session.chosen_sas_methods = content.get("short_authentication_string") or ["emoji", "decimal"]
        session.their_commitment = content.get("commitment") or ""

        key_msg = ToDeviceMessage(
            type="m.key.verification.key",
            recipient=session.other_user,
            recipient_device=session.other_device,
            content={
                "transaction_id": tx_id,
                "key": session.own_pubkey,
            },
        )
        await self.client.to_device(key_msg)
        logger.info(
            "m.key.verification.accept empfangen -> eigenen Curve25519-Key gesendet an %s (%s), tx=%s",
            session.other_user,
            session.other_device,
            tx_id,
        )
        return None

    async def handle_key(self, event: KeyVerificationKey) -> Optional[SasSession]:
        """Handles m.key.verification.key, sends our public key if responder, derives SAS, and optionally auto-confirms."""
        if event.sender != self.allowed_user_id:
            return None

        tx_id = event.transaction_id
        session = self.sessions.get(tx_id)
        if not session:
            # Only participate in verification transactions initiated by our Observer
            return None
        self._clear_nio_outgoing_for_tx(tx_id)
        session = self.sessions.get(tx_id)
        if not session or not session.sas:
            return None

        their_pubkey = event.key
        session.their_pubkey = their_pubkey
        session.established = session.sas.diffie_hellman(
            vodozemac.Curve25519PublicKey.from_base64(their_pubkey)
        )

        # If the other party initiated start, we send our ephemeral Curve25519 public key back now.
        # If we initiated start, we already sent our key upon receiving m.key.verification.accept.
        if not session.we_started:
            key_msg = ToDeviceMessage(
                type="m.key.verification.key",
                recipient=session.other_user,
                recipient_device=session.other_device,
                content={
                    "transaction_id": tx_id,
                    "key": session.own_pubkey,
                },
            )
            await self.client.to_device(key_msg)

        # Compute SAS extra_info (initiator MUST come first per Matrix Spec!)
        if session.we_started:
            first_u, first_d, first_k = self.client.user_id, self.client.device_id, session.own_pubkey
            second_u, second_d, second_k = session.other_user, session.other_device, session.their_pubkey
        else:
            first_u, first_d, first_k = session.other_user, session.other_device, session.their_pubkey
            second_u, second_d, second_k = self.client.user_id, self.client.device_id, session.own_pubkey

        if session.chosen_key_agreement == "curve25519-hkdf-sha256":
            extra_info = (
                f"MATRIX_KEY_VERIFICATION_SAS|"
                f"{first_u}|{first_d}|{first_k}|"
                f"{second_u}|{second_d}|{second_k}|"
                f"{tx_id}"
            )
        else:
            extra_info = (
                f"MATRIX_KEY_VERIFICATION_SAS"
                f"{first_u}{first_d}"
                f"{second_u}{second_d}"
                f"{tx_id}"
            )

        sas_bytes = session.established.bytes(extra_info)
        session.emojis = [SAS_EMOJI_TABLE[idx] for idx in sas_bytes.emoji_indices]
        session.decimals = tuple(sas_bytes.decimals)

        logger.info(
            "SAS Emojis berechnet für tx=%s (we_started=%s): %s (Decimals: %s)",
            tx_id,
            session.we_started,
            session.formatted_emojis(),
            session.formatted_decimals(),
        )

        if self.auto_confirm:
            logger.info("Auto-Confirm aktiv: sende m.key.verification.mac automatisch für tx=%s", tx_id)
            await self.confirm_session(tx_id)

        return session

    async def handle_mac(self, event: KeyVerificationMac) -> Tuple[Optional[SasSession], bool]:
        """
        Verifies the other device's MAC.
        Returns (session, is_now_completely_verified).
        """
        if event.sender != self.allowed_user_id:
            return None, False

        tx_id = event.transaction_id
        session = self.sessions.get(tx_id)
        if not session or not session.established:
            return None, False
        self._clear_nio_outgoing_for_tx(tx_id)

        their_info_base = (
            f"MATRIX_KEY_VERIFICATION_MAC"
            f"{session.other_user}{session.other_device}"
            f"{self.client.user_id}{self.client.device_id}{tx_id}"
        )

        # 1. Verify KEY_IDS MAC
        sorted_key_ids = ",".join(sorted(event.mac.keys()))
        expected_keys_mac = session.calculate_mac(sorted_key_ids, their_info_base + "KEY_IDS")
        if not hmac.compare_digest(expected_keys_mac, event.keys):
            logger.warning("SAS KEY_IDS MAC mismatch für tx=%s", tx_id)
            await self._send_cancel(
                session.other_user,
                session.other_device,
                tx_id,
                "m.key_mismatch",
                "Key IDs MAC mismatch",
            )
            self.sessions.pop(tx_id, None)
            return session, False

        # 2. Verify the other device's Ed25519 fingerprint key if present in our device store
        other_dev_key_id = f"ed25519:{session.other_device}"
        if other_dev_key_id in event.mac and self.client.olm:
            olm_device = self._get_olm_device(session.other_user, session.other_device)
            if olm_device is None:
                # Query latest device keys once if not yet cached
                try:
                    self.client.olm.users_for_key_query.add(session.other_user)
                    await self.client.keys_query()
                    olm_device = self._get_olm_device(session.other_user, session.other_device)
                except Exception:  # noqa: BLE001
                    olm_device = None

            if olm_device is not None:
                expected_dev_mac = session.calculate_mac(
                    olm_device.ed25519,
                    their_info_base + other_dev_key_id,
                )
                if not hmac.compare_digest(expected_dev_mac, event.mac[other_dev_key_id]):
                    logger.warning("SAS Device Ed25519 MAC mismatch für tx=%s", tx_id)
                    await self._send_cancel(
                        session.other_user,
                        session.other_device,
                        tx_id,
                        "m.key_mismatch",
                        "Device key MAC mismatch",
                    )
                    self.sessions.pop(tx_id, None)
                    return session, False

        session.they_sent_valid_mac = True
        logger.info("Gültigen SAS-MAC von %s (%s) empfangen, tx=%s", session.other_user, session.other_device, tx_id)

        if session.we_sent_mac:
            await self._complete_verification(session)
            return session, True

        return session, False

    async def handle_cancel(self, event: KeyVerificationCancel) -> Optional[Tuple[str, str]]:
        """Handles m.key.verification.cancel and cleans up the session."""
        tx_id = event.transaction_id
        session = self.sessions.get(tx_id)
        if not session:
            # Only participate in verification transactions initiated by our Observer
            return None
        self._clear_nio_outgoing_for_tx(tx_id)
        session = self.sessions.pop(tx_id, None)
        if not session:
            return None
        logger.info("Verifizierung tx=%s abgebrochen: %s (%s)", tx_id, event.code, event.reason)
        return event.code, event.reason

    async def confirm_session(self, tx_id: Optional[str] = None) -> Tuple[Optional[SasSession], bool]:
        """
        Called when the parent confirms the emojis match (via `!verify`).
        Sends our m.key.verification.mac, and if the other side already sent theirs,
        immediately sends m.key.verification.done.
        """
        session = self.sessions.get(tx_id) if tx_id else self.get_latest_active_session()
        if not session or not session.established or not self.client.olm:
            return None, False

        if not session.we_sent_mac:
            own_ed25519 = self.client.olm.account.identity_keys["ed25519"]
            own_key_id = f"ed25519:{self.client.device_id}"
            own_info_base = (
                f"MATRIX_KEY_VERIFICATION_MAC"
                f"{self.client.user_id}{self.client.device_id}"
                f"{session.other_user}{session.other_device}{session.transaction_id}"
            )
            mac_value = session.calculate_mac(own_ed25519, own_info_base + own_key_id)
            keys_mac = session.calculate_mac(own_key_id, own_info_base + "KEY_IDS")

            mac_msg = ToDeviceMessage(
                type="m.key.verification.mac",
                recipient=session.other_user,
                recipient_device=session.other_device,
                content={
                    "transaction_id": session.transaction_id,
                    "mac": {own_key_id: mac_value},
                    "keys": keys_mac,
                },
            )
            await self.client.to_device(mac_msg)
            session.we_confirmed = True
            session.we_sent_mac = True
            logger.info("m.key.verification.mac gesendet an %s (%s), tx=%s", session.other_user, session.other_device, session.transaction_id)

        if session.they_sent_valid_mac:
            await self._complete_verification(session)
            return session, True

        return session, False

    async def cancel_latest_session(self) -> Optional[SasSession]:
        """Cancels the active SAS verification session (e.g., on `!verify cancel`)."""
        session = self.get_latest_active_session()
        if not session:
            return None
        await self._send_cancel(
            session.other_user,
            session.other_device,
            session.transaction_id,
            "m.mismatched_sas",
            "Canceled by parent",
        )
        self.sessions.pop(session.transaction_id, None)
        return session

    async def _send_done(self, session: SasSession) -> None:
        done_msg = ToDeviceMessage(
            type="m.key.verification.done",
            recipient=session.other_user,
            recipient_device=session.other_device,
            content={"transaction_id": session.transaction_id},
        )
        await self.client.to_device(done_msg)
        session.done_sent = True
        logger.info("m.key.verification.done gesendet an %s (%s), tx=%s", session.other_user, session.other_device, session.transaction_id)

    async def _complete_verification(self, session: SasSession) -> None:
        if not session.done_sent:
            await self._send_done(session)
        olm_device = self._get_olm_device(session.other_user, session.other_device)
        if olm_device is not None:
            self.client.verify_device(olm_device)
        self.sessions.pop(session.transaction_id, None)

    async def _send_cancel(
        self,
        recipient: str,
        recipient_device: str,
        tx_id: str,
        code: str,
        reason: str,
    ) -> None:
        cancel_msg = ToDeviceMessage(
            type="m.key.verification.cancel",
            recipient=recipient,
            recipient_device=recipient_device,
            content={
                "transaction_id": tx_id,
                "code": code,
                "reason": reason,
            },
        )
        await self.client.to_device(cancel_msg)
