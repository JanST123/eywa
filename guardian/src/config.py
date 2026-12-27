"""Configuration loading and validation for Matrix Child Guardian."""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional
import yaml
from pydantic import BaseModel, Field, field_validator


class HomeserverConfig(BaseModel):
    url: str = Field(default="http://matrix-synapse:8008")
    domain: str = Field(default="example.com")


class MatrixAccountConfig(BaseModel):
    user_id: str
    access_token: str = ""
    device_id: str = ""
    password: str = ""
    device_name: str = "Matrix Child Guardian"

    @field_validator("user_id")
    @classmethod
    def validate_user_id(cls, value: str) -> str:
        if not value.startswith("@") or ":" not in value:
            raise ValueError(f"Ungültige Matrix user_id '{value}' (erwartet Format @user:domain)")
        return value


class GeminiConfig(BaseModel):
    api_key: str = Field(default="")
    model: str = Field(default="gemini-3.8-flash")
    store_interactions: bool = Field(default=False)

    @field_validator("model")
    @classmethod
    def normalize_model(cls, value: str) -> str:
        # Falls der Nutzer "gemini-3.5-flash" in config.yaml schreibt, mappen wir
        # es transparent auf ein gültiges Modell des aktuellen google-genai SDKs
        # oder lassen gemini-3.8-flash / gemini-3.5-flash-lite direkt zu.
        alias_map = {
            "gemini-3.5-flash": "gemini-3.8-flash",
            "gemini-2.5-flash": "gemini-3.8-flash",
            "gemini-2.0-flash": "gemini-3.8-flash",
        }
        return alias_map.get(value.strip(), value.strip())


class AnalysisConfig(BaseModel):
    batch_message_threshold: int = Field(default=8, ge=1, le=100)
    max_wait_seconds: int = Field(default=600, ge=30, le=86400)
    context_window_messages: int = Field(default=25, ge=5, le=200)
    min_alert_severity: str = Field(default="medium")
    default_summary_messages: int = Field(default=40, ge=5, le=200)
    alert_cooldown_days: int = Field(default=14, ge=0, le=365)


class BridgesConfig(BaseModel):
    only_monitor_bridged_rooms: bool = True
    bot_user_ids: List[str] = Field(
        default_factory=lambda: [
            "@whatsappbot:example.com",
            "@signalbot:example.com",
            "@telegrambot:example.com",
        ]
    )
    ghost_user_prefixes: List[str] = Field(
        default_factory=lambda: [
            "@whatsapp_",
            "@signal_",
            "@telegram_",
        ]
    )


class FamilyConfig(BaseModel):
    family_id: str = "default_family"
    child_name: str = "Kind"
    child_age: int = Field(default=12, ge=4, le=18)
    child: MatrixAccountConfig
    parent_user_ids: List[str]
    parent_email: str = ""
    parent_alert_room_id: str = ""
    language: str = "de"


class StorageConfig(BaseModel):
    data_dir: str = "/data"
    log_level: str = "INFO"


class AppConfig(BaseModel):
    homeserver: HomeserverConfig
    guardian_bot: MatrixAccountConfig
    gemini: GeminiConfig = Field(default_factory=GeminiConfig)
    analysis: AnalysisConfig = Field(default_factory=AnalysisConfig)
    bridges: BridgesConfig = Field(default_factory=BridgesConfig)
    families: List[FamilyConfig]
    storage: StorageConfig = Field(default_factory=StorageConfig)


def load_config(config_path: Optional[str | Path] = None) -> AppConfig:
    """Loads configuration from YAML file and applies environment variable overrides."""
    path = Path(config_path or os.environ.get("GUARDIAN_CONFIG", "config.yaml"))
    if not path.exists():
        raise FileNotFoundError(
            f"Konfigurationsdatei nicht gefunden: {path}. "
            f"Bitte kopiere config.example.yaml nach {path} und passe sie an."
        )

    with path.open("r", encoding="utf-8") as f:
        raw_data = yaml.safe_load(f) or {}

    config = AppConfig.model_validate(raw_data)

    # Environment variable overrides
    env_api_key = os.environ.get("GEMINI_API_KEY")
    if env_api_key:
        config.gemini.api_key = env_api_key

    env_data_dir = os.environ.get("GUARDIAN_DATA_DIR")
    if env_data_dir:
        config.storage.data_dir = env_data_dir

    if not config.gemini.api_key:
        raise ValueError(
            "Kein Gemini API Key konfiguriert! Bitte setze 'gemini.api_key' in config.yaml "
            "oder die Umgebungsvariable GEMINI_API_KEY."
        )

    return config
