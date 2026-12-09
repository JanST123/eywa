"""Lightweight SQLite state tracker for known rooms and sync tokens (NO message storage!)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional
import aiosqlite


@dataclass
class KnownRoomRecord:
    room_id: str
    family_id: str
    child_user_id: str
    display_name: str
    bridge_network: str
    is_group_chat: bool
    first_seen_at: str


class StateStore:
    """
    Stores only room metadata (which rooms the child has already joined) and sync batch tokens.
    Message contents are NEVER stored here.
    """

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    async def initialize(self) -> None:
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                """
                CREATE TABLE IF NOT EXISTS known_rooms (
                    room_id TEXT NOT NULL,
                    family_id TEXT NOT NULL,
                    child_user_id TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    bridge_network TEXT NOT NULL,
                    is_group_chat INTEGER NOT NULL DEFAULT 0,
                    first_seen_at TEXT NOT NULL,
                    PRIMARY KEY (room_id, child_user_id)
                )
                """
            )
            await db.execute(
                """
                CREATE TABLE IF NOT EXISTS kv_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            await db.commit()

    async def is_room_known(self, room_id: str, child_user_id: str) -> bool:
        async with aiosqlite.connect(self.db_path) as db:
            cursor = await db.execute(
                "SELECT 1 FROM known_rooms WHERE room_id = ? AND child_user_id = ?",
                (room_id, child_user_id),
            )
            row = await cursor.fetchone()
            return row is not None

    async def register_room(
        self,
        room_id: str,
        family_id: str,
        child_user_id: str,
        display_name: str,
        bridge_network: str,
        is_group_chat: bool,
    ) -> bool:
        """
        Registers a room if not already known.
        Returns True if the room was newly added, False if it was already known.
        """
        if await self.is_room_known(room_id, child_user_id):
            # Update display name or group flag if changed
            async with aiosqlite.connect(self.db_path) as db:
                await db.execute(
                    """
                    UPDATE known_rooms
                    SET display_name = ?, bridge_network = ?, is_group_chat = ?
                    WHERE room_id = ? AND child_user_id = ?
                    """,
                    (
                        display_name,
                        bridge_network,
                        1 if is_group_chat else 0,
                        room_id,
                        child_user_id,
                    ),
                )
                await db.commit()
            return False

        now_iso = datetime.now(timezone.utc).isoformat()
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                """
                INSERT INTO known_rooms (
                    room_id, family_id, child_user_id, display_name,
                    bridge_network, is_group_chat, first_seen_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    room_id,
                    family_id,
                    child_user_id,
                    display_name,
                    bridge_network,
                    1 if is_group_chat else 0,
                    now_iso,
                ),
            )
            await db.commit()
        return True

    async def list_known_rooms(self, family_id: str) -> List[KnownRoomRecord]:
        async with aiosqlite.connect(self.db_path) as db:
            cursor = await db.execute(
                """
                SELECT room_id, family_id, child_user_id, display_name,
                       bridge_network, is_group_chat, first_seen_at
                FROM known_rooms
                WHERE family_id = ?
                ORDER BY first_seen_at ASC
                """,
                (family_id,),
            )
            rows = await cursor.fetchall()
            return [
                KnownRoomRecord(
                    room_id=r[0],
                    family_id=r[1],
                    child_user_id=r[2],
                    display_name=r[3],
                    bridge_network=r[4],
                    is_group_chat=bool(r[5]),
                    first_seen_at=r[6],
                )
                for r in rows
            ]

    async def get_kv(self, key: str) -> Optional[str]:
        async with aiosqlite.connect(self.db_path) as db:
            cursor = await db.execute("SELECT value FROM kv_state WHERE key = ?", (key,))
            row = await cursor.fetchone()
            return row[0] if row else None

    async def set_kv(self, key: str, value: str) -> None:
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                """
                INSERT INTO kv_state (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (key, value),
            )
            await db.commit()

    async def set_room_trusted(self, family_id: str, room_id: str, trusted: bool) -> None:
        await self.set_kv(f"trusted_room:{family_id}:{room_id}", "1" if trusted else "0")

    async def is_room_trusted(self, family_id: str, room_id: str) -> bool:
        val = await self.get_kv(f"trusted_room:{family_id}:{room_id}")
        return val == "1"

    async def set_room_alert_timestamp(
        self,
        family_id: str,
        room_id: str,
        timestamp: Optional[datetime] = None,
    ) -> None:
        ts = timestamp or datetime.now(timezone.utc)
        await self.set_kv(f"alert_cooldown:{family_id}:{room_id}", ts.isoformat())

    async def get_room_alert_cooldown_until(
        self,
        family_id: str,
        room_id: str,
        cooldown_days: int,
    ) -> Optional[datetime]:
        """Returns the UTC datetime until which alerts for this room are paused, or None if active."""
        if cooldown_days <= 0:
            return None
        raw = await self.get_kv(f"alert_cooldown:{family_id}:{room_id}")
        if not raw:
            return None
        try:
            last_alert = datetime.fromisoformat(raw)
        except ValueError:
            return None
        cooldown_until = last_alert + timedelta(days=cooldown_days)
        if datetime.now(timezone.utc) < cooldown_until:
            return cooldown_until
        return None
