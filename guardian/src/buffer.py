"""Ephemeral in-memory sliding-window message buffer and sender anonymizer."""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from typing import Deque, Dict, List, Optional, Tuple

from src.models import EphemeralMessage


class RoomMessageBuffer:
    """
    Holds a strictly ephemeral in-memory sliding window of recent messages for a single room.
    No message content is ever persisted to disk.
    """

    def __init__(
        self,
        room_id: str,
        child_user_id: str,
        child_label: str = "Kind",
        max_context_messages: int = 25,
    ) -> None:
        self.room_id = room_id
        self.child_user_id = child_user_id
        self.child_label = child_label
        self.max_context_messages = max_context_messages

        self._messages: Deque[EphemeralMessage] = deque(maxlen=max_context_messages)
        self._unscanned_count: int = 0
        self._first_unscanned_at: Optional[datetime] = None
        self._last_scanned_at: Optional[datetime] = None

        # Consistent mapping within the room session: matrix_user_id -> "Teilnehmer_1"
        self._sender_pseudonyms: Dict[str, str] = {}
        self._next_participant_index: int = 1

    @property
    def unscanned_count(self) -> int:
        return self._unscanned_count

    @property
    def total_buffered(self) -> int:
        return len(self._messages)

    @property
    def first_unscanned_at(self) -> Optional[datetime]:
        return self._first_unscanned_at

    def get_pseudonym(self, sender_id: str) -> str:
        """Returns a consistent anonymous label ('Kind' or 'Teilnehmer_N') for a sender."""
        if sender_id == self.child_user_id:
            return self.child_label
        if sender_id not in self._sender_pseudonyms:
            self._sender_pseudonyms[sender_id] = f"Teilnehmer_{self._next_participant_index}"
            self._next_participant_index += 1
        return self._sender_pseudonyms[sender_id]

    def add_message(
        self,
        event_id: str,
        sender_id: str,
        sender_display_name: str,
        text: str,
        timestamp: Optional[datetime] = None,
        media_type: Optional[str] = None,
    ) -> None:
        """Appends a new message to the in-memory ring buffer."""
        cleaned = (text or "").strip()
        if not cleaned and not media_type:
            return

        now = timestamp or datetime.now(timezone.utc)
        msg = EphemeralMessage(
            event_id=event_id,
            sender_id=sender_id,
            sender_display_name=sender_display_name,
            text=cleaned or f"[{media_type or 'Medien-Nachricht'}]",
            timestamp=now,
            is_child=(sender_id == self.child_user_id),
            media_type=media_type,
        )
        self._messages.append(msg)
        self._unscanned_count += 1
        if self._first_unscanned_at is None:
            self._first_unscanned_at = datetime.now(timezone.utc)

    def should_trigger_scan(
        self,
        batch_threshold: int,
        max_wait_seconds: int,
        now: Optional[datetime] = None,
    ) -> bool:
        """Determines whether this room buffer is ready for a periodic AI safety check."""
        if self._unscanned_count <= 0:
            return False
        if self._unscanned_count >= batch_threshold:
            return True
        if self._first_unscanned_at is not None:
            current = now or datetime.now(timezone.utc)
            elapsed = (current - self._first_unscanned_at).total_seconds()
            if elapsed >= max_wait_seconds:
                return True
        return False

    def format_anonymized_transcript(
        self,
        messages: Optional[List[EphemeralMessage]] = None,
    ) -> Tuple[str, int]:
        """
        Formats the buffered messages (or an explicitly supplied list) into an anonymized
        transcript ready for Gemini analysis. Also scrubs occurrences of real display names
        from the message body where possible.
        """
        target_messages = list(messages) if messages is not None else list(self._messages)
        if not target_messages:
            return "", 0

        # Build a name-scrubbing dictionary from known display names in the batch
        name_replacements: Dict[str, str] = {}
        for msg in target_messages:
            pseudo = self.get_pseudonym(msg.sender_id)
            display = (msg.sender_display_name or "").strip()
            if display and len(display) >= 3 and display.lower() not in ("kind", "whatsapp"):
                name_replacements[display] = pseudo

        lines: List[str] = []
        for msg in target_messages:
            pseudo = self.get_pseudonym(msg.sender_id)
            ts_str = msg.timestamp.strftime("%H:%M")
            sanitized_text = msg.text
            for real_name, replacement in name_replacements.items():
                sanitized_text = sanitized_text.replace(real_name, replacement)

            if msg.media_type:
                lines.append(f"[{ts_str}] {pseudo} ({msg.media_type}): {sanitized_text}")
            else:
                lines.append(f"[{ts_str}] {pseudo}: {sanitized_text}")

        return "\n".join(lines), len(target_messages)

    def mark_scanned(
        self,
        clear_context: bool = False,
        scanned_unscanned: Optional[int] = None,
    ) -> None:
        """Updates the unscanned counter after an AI check finishes without dropping messages received mid-scan."""
        now = datetime.now(timezone.utc)
        self._last_scanned_at = now
        if clear_context:
            self._messages.clear()
            self._unscanned_count = 0
            self._first_unscanned_at = None
            return
        if scanned_unscanned is None:
            self._unscanned_count = 0
            self._first_unscanned_at = None
        else:
            self._unscanned_count = max(0, self._unscanned_count - scanned_unscanned)
            self._first_unscanned_at = now if self._unscanned_count > 0 else None
