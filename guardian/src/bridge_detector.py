"""Detection of Mautrix WhatsApp/Signal/Telegram bridged rooms and chat types."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List

from src.config import BridgesConfig


@dataclass
class BridgedRoomInfo:
    """Metadata about a Matrix room and its bridge classification."""

    room_id: str
    display_name: str
    is_bridged: bool
    bridge_network: str  # e.g., "WhatsApp", "Signal", "Telegram", "Matrix"
    is_group_chat: bool
    ghost_members: List[str] = field(default_factory=list)
    ghost_display_names: List[str] = field(default_factory=list)
    total_member_count: int = 0

    @property
    def chat_type_label_de(self) -> str:
        if not self.is_bridged:
            return "Matrix-Gruppenchat" if self.is_group_chat else "Matrix-Direktchat"
        if self.is_group_chat:
            return f"{self.bridge_network}-Gruppenchat"
        return f"{self.bridge_network}-Direktchat (1:1 Kontakt)"


class BridgeDetector:
    """Classifies Matrix rooms into WhatsApp/Signal/Telegram direct chats or groups."""

    def __init__(self, bridges_config: BridgesConfig) -> None:
        self.config = bridges_config

    def is_bridge_bot(self, user_id: str) -> bool:
        return user_id in self.config.bot_user_ids

    def is_ghost_user(self, user_id: str) -> bool:
        return any(
            user_id.startswith(prefix) for prefix in self.config.ghost_user_prefixes
        )

    def detect_network_name(self, member_ids: List[str]) -> str:
        for uid in member_ids:
            lower = uid.lower()
            if "whatsapp" in lower:
                return "WhatsApp"
            if "signal" in lower:
                return "Signal"
            if "telegram" in lower:
                return "Telegram"
        return "Matrix"

    def inspect_room(
        self,
        room_id: str,
        room_display_name: str,
        members: Dict[str, str],  # user_id -> display_name
        child_user_id: str,
    ) -> BridgedRoomInfo:
        """
        Inspects a room's member dictionary (user_id -> display_name) to determine:
        1. Whether it is a bridged room (contains a bridge bot or ghost user)
        2. Whether it is a 1:1 direct chat or a group chat
        """
        member_ids = list(members.keys())
        has_bridge_bot = any(self.is_bridge_bot(uid) for uid in member_ids)
        ghost_ids = [uid for uid in member_ids if self.is_ghost_user(uid)]
        ghost_names = [
            members.get(uid) or uid for uid in ghost_ids
        ]

        is_bridged = has_bridge_bot or len(ghost_ids) > 0
        network = self.detect_network_name(member_ids) if is_bridged else "Matrix"

        # Count non-bot human/ghost participants excluding the child and the bridge bot itself
        other_participants = [
            uid
            for uid in member_ids
            if uid != child_user_id and not self.is_bridge_bot(uid)
        ]

        # In mautrix-whatsapp:
        # - A 1:1 direct chat typically has: child + @whatsappbot + 1 ghost user (@whatsapp_12345)
        #   (or with double puppeting: child + @whatsappbot + 1 ghost user).
        # - A group chat has either >1 ghost users OR >1 non-bot other participants.
        if is_bridged:
            is_group_chat = len(ghost_ids) > 1 or len(other_participants) > 1
        else:
            is_group_chat = len(other_participants) > 1

        clean_name = (room_display_name or "").strip() or "Unbenannter Chat"

        return BridgedRoomInfo(
            room_id=room_id,
            display_name=clean_name,
            is_bridged=is_bridged,
            bridge_network=network,
            is_group_chat=is_group_chat,
            ghost_members=ghost_ids,
            ghost_display_names=ghost_names,
            total_member_count=len(other_participants) + 1,  # child + others (excluding bridge technical bot)
        )
