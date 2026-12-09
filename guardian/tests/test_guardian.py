"""Unit tests for Matrix Child Guardian core components (anonymization, bridge detection, state, config)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from src.bridge_detector import BridgeDetector
from src.buffer import RoomMessageBuffer
from src.config import BridgesConfig, GeminiConfig
from src.models import SafetyAnalysisResult, SeverityLevel
from src.state import StateStore


def test_gemini_model_normalization() -> None:
    """Checks that gemini-3.5-flash is cleanly accepted/normalized and 3.8-flash / 3.5-flash-lite work."""
    cfg_alias = GeminiConfig(api_key="test", model="gemini-3.5-flash")
    assert cfg_alias.model == "gemini-3.8-flash"

    cfg_lite = GeminiConfig(api_key="test", model="gemini-3.5-flash-lite")
    assert cfg_lite.model == "gemini-3.5-flash-lite"


def test_bridge_detector_classifications() -> None:
    """Verifies accurate detection of WhatsApp 1:1 chats vs WhatsApp group chats vs non-bridged rooms."""
    detector = BridgeDetector(
        BridgesConfig(
            only_monitor_bridged_rooms=True,
            bot_user_ids=["@whatsappbot:home.org", "@signalbot:home.org"],
            ghost_user_prefixes=["@whatsapp_", "@signal_"],
        )
    )

    # 1. WhatsApp 1:1 Direct Chat
    direct_info = detector.inspect_room(
        room_id="!direct1:home.org",
        room_display_name="Max Mustermann",
        members={
            "@kind:home.org": "Leo",
            "@whatsappbot:home.org": "WhatsApp Bridge Bot",
            "@whatsapp_491701234567:home.org": "Max Mustermann",
        },
        child_user_id="@kind:home.org",
    )
    assert direct_info.is_bridged is True
    assert direct_info.bridge_network == "WhatsApp"
    assert direct_info.is_group_chat is False
    assert direct_info.total_member_count == 2
    assert "Direktchat" in direct_info.chat_type_label_de

    # 2. WhatsApp Group Chat
    group_info = detector.inspect_room(
        room_id="!group1:home.org",
        room_display_name="Klasse 6b",
        members={
            "@kind:home.org": "Leo",
            "@whatsappbot:home.org": "WhatsApp Bridge Bot",
            "@whatsapp_491701111111:home.org": "Tom",
            "@whatsapp_491702222222:home.org": "Lisa",
            "@whatsapp_491703333333:home.org": "Paul",
        },
        child_user_id="@kind:home.org",
    )
    assert group_info.is_bridged is True
    assert group_info.bridge_network == "WhatsApp"
    assert group_info.is_group_chat is True
    assert group_info.total_member_count == 4
    assert "Gruppenchat" in group_info.chat_type_label_de

    # 3. Pure Matrix internal chat (not bridged)
    matrix_info = detector.inspect_room(
        room_id="!matrix1:home.org",
        room_display_name="Familienchat",
        members={
            "@kind:home.org": "Leo",
            "@papa:home.org": "Papa",
        },
        child_user_id="@kind:home.org",
    )
    assert matrix_info.is_bridged is False
    assert matrix_info.bridge_network == "Matrix"


def test_ephemeral_buffer_and_anonymization() -> None:
    """Verifies that real names and sender IDs are scrubbed from transcripts before Gemini sees them."""
    buf = RoomMessageBuffer(
        room_id="!group1:home.org",
        child_user_id="@kind:home.org",
        child_label="Kind",
        max_context_messages=10,
    )

    t0 = datetime(2026, 11, 27, 14, 0, tzinfo=timezone.utc)
    buf.add_message(
        event_id="$1",
        sender_id="@whatsapp_111:home.org",
        sender_display_name="Maximilian",
        text="Hallo zusammen, weiß jemand was wir in Mathe aufhaben?",
        timestamp=t0,
    )
    buf.add_message(
        event_id="$2",
        sender_id="@kind:home.org",
        sender_display_name="Leo",
        text="Ja Maximilian, Seite 42 Nummer 3!",
        timestamp=t0 + timedelta(minutes=1),
    )
    buf.add_message(
        event_id="$3",
        sender_id="@whatsapp_222:home.org",
        sender_display_name="Sophie",
        text="Danke Leo und Maximilian!",
        timestamp=t0 + timedelta(minutes=2),
    )

    assert buf.unscanned_count == 3
    assert buf.should_trigger_scan(batch_threshold=5, max_wait_seconds=600, now=t0 + timedelta(minutes=3)) is False
    assert buf.should_trigger_scan(batch_threshold=3, max_wait_seconds=600, now=t0 + timedelta(minutes=3)) is True
    assert buf.should_trigger_scan(batch_threshold=10, max_wait_seconds=120, now=t0 + timedelta(minutes=5)) is True

    transcript, count = buf.format_anonymized_transcript()
    assert count == 3
    # Verify real names are scrubbed and replaced with pseudonyms
    assert "Maximilian" not in transcript
    assert "Sophie" not in transcript
    assert "Leo" not in transcript
    assert "Teilnehmer_1" in transcript
    assert "Teilnehmer_2" in transcript
    assert "Kind" in transcript

    buf.mark_scanned(clear_context=False)
    assert buf.unscanned_count == 0
    assert buf.total_buffered == 3


def test_safety_analysis_schema_validation() -> None:
    """Verifies that Pydantic schema for Gemini structured output validates properly."""
    sample_json = """
    {
      "is_safe": false,
      "severity": "high",
      "categories": ["grooming"],
      "summary_de": "Ein unbekannter Kontakt fragt das Kind nach seiner Adresse und bittet um Geheimhaltung vor den Eltern.",
      "parent_advice_de": "Sprechen Sie ruhig mit Ihrem Kind über den Kontakt.",
      "excerpts": [
        {
          "anonymized_sender": "Teilnehmer_1",
          "excerpt": "Sag deinen Eltern nichts davon, wo treffen wir uns allein?",
          "reason": "Typisches Grooming-Muster (Geheimhaltung + privates Treffen)."
        }
      ]
    }
    """
    parsed = SafetyAnalysisResult.model_validate_json(sample_json)
    assert parsed.is_safe is False
    assert SeverityLevel(parsed.severity).rank >= SeverityLevel.MEDIUM.rank
    assert len(parsed.excerpts) == 1


@pytest.mark.asyncio
async def test_state_store_known_rooms(tmp_path: Path) -> None:
    """Verifies that StateStore tracks known room IDs without storing any message contents."""
    db_file = tmp_path / "guardian_state.db"
    store = StateStore(db_file)
    await store.initialize()

    is_new_1 = await store.register_room(
        room_id="!roomA:home.org",
        family_id="fam1",
        child_user_id="@kind:home.org",
        display_name="Max",
        bridge_network="WhatsApp",
        is_group_chat=False,
    )
    assert is_new_1 is True

    # Re-registering the same room returns False (already known)
    is_new_2 = await store.register_room(
        room_id="!roomA:home.org",
        family_id="fam1",
        child_user_id="@kind:home.org",
        display_name="Max Mustermann",
        bridge_network="WhatsApp",
        is_group_chat=False,
    )
    assert is_new_2 is False

    rooms = await store.list_known_rooms("fam1")
    assert len(rooms) == 1
    assert rooms[0].display_name == "Max Mustermann"
