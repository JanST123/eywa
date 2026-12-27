"""Pydantic data models for configuration, ephemeral message buffering, and Gemini structured outputs."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import List, Literal, Optional
from pydantic import BaseModel, Field


class SeverityLevel(str, Enum):
    """Severity levels for child safety findings."""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        ranks = {
            SeverityLevel.NONE: 0,
            SeverityLevel.LOW: 1,
            SeverityLevel.MEDIUM: 2,
            SeverityLevel.HIGH: 3,
            SeverityLevel.CRITICAL: 4,
        }
        return ranks[self]


class RiskCategory(str, Enum):
    """Categories of potentially harmful content."""

    BULLYING = "bullying"
    GROOMING = "grooming"
    SEXUAL_EXPLICIT = "sexual_explicit"
    SELF_HARM = "self_harm"
    VIOLENCE_EXTORTION = "violence_extortion"
    HATE_SPEECH = "hate_speech"
    ILLEGAL_DRUGS = "illegal_drugs"
    OTHER_DANGER = "other_danger"

    @property
    def label_de(self) -> str:
        labels = {
            RiskCategory.BULLYING: "Cybermobbing / Ausgrenzung / Beleidigung",
            RiskCategory.GROOMING: "Cybergrooming / Verdächtige Kontaktaufnahme",
            RiskCategory.SEXUAL_EXPLICIT: "Sexuelle oder explizite Inhalte",
            RiskCategory.SELF_HARM: "Selbstgefährdung / Psychische Krise",
            RiskCategory.VIOLENCE_EXTORTION: "Gewaltandrohung / Erpressung / Nötigung",
            RiskCategory.HATE_SPEECH: "Volksverhetzung / Hassrede / Extremismus",
            RiskCategory.ILLEGAL_DRUGS: "Drogen / Illegale Substanzen oder Straftaten",
            RiskCategory.OTHER_DANGER: "Sonstige Gefährdung des Kindeswohls",
        }
        return labels.get(self, self.value)

    @property
    def label_en(self) -> str:
        labels = {
            RiskCategory.BULLYING: "Cyberbullying / Exclusion / Harassment",
            RiskCategory.GROOMING: "Cybergrooming / Suspicious Contact",
            RiskCategory.SEXUAL_EXPLICIT: "Sexual or Explicit Content",
            RiskCategory.SELF_HARM: "Self-Harm / Mental Health Crisis",
            RiskCategory.VIOLENCE_EXTORTION: "Threats of Violence / Extortion / Coercion",
            RiskCategory.HATE_SPEECH: "Hate Speech / Extremism",
            RiskCategory.ILLEGAL_DRUGS: "Drugs / Illegal Substances or Crimes",
            RiskCategory.OTHER_DANGER: "Other Child Safety Risk",
        }
        return labels.get(self, self.value)

    def label(self, lang: str = "de") -> str:
        return self.label_en if lang == "en" else self.label_de


class EvidenceExcerpt(BaseModel):
    """A short excerpt from the analyzed chat window serving as evidence for parents."""

    anonymized_sender: str = Field(
        description="Der anonymisierte Absender (z.B. 'Kind', 'Kontakt_1', 'Teilnehmer_2')."
    )
    excerpt: str = Field(
        description="Kurzer, wörtlicher Textauszug (max. 1-2 Sätze), der das Problem belegt."
    )
    reason: str = Field(
        description="Kurze Erklärung, warum genau dieser Auszug problematisch ist."
    )


class SafetyAnalysisResult(BaseModel):
    """Structured JSON schema returned by Gemini for periodic child safety checks."""

    is_safe: bool = Field(
        description="True, wenn der Chatverlauf harmlos/altersgerecht ist. False, wenn ein Risiko vorliegt."
    )
    severity: Literal["none", "low", "medium", "high", "critical"] = Field(
        description="Schweregrad des Risikos: 'none', 'low', 'medium', 'high' oder 'critical'."
    )
    categories: List[
        Literal[
            "bullying",
            "grooming",
            "sexual_explicit",
            "self_harm",
            "violence_extortion",
            "hate_speech",
            "illegal_drugs",
            "other_danger",
        ]
    ] = Field(
        default_factory=list,
        description="Liste der erkannten Risikokategorien (leer wenn is_safe=True).",
    )
    summary_de: str = Field(
        description="Sachliche, datenschutzfreundliche Zusammenfassung des Vorfalls auf Deutsch für die Eltern (2-4 Sätze)."
    )
    parent_advice_de: str = Field(
        description="Konkrete, einfühlsame Handlungsempfehlung für die Eltern auf Deutsch."
    )
    excerpts: List[EvidenceExcerpt] = Field(
        default_factory=list,
        description="Maximal 1 bis 3 kurze Beleg-Auszüge aus den Nachrichten (leer wenn is_safe=True).",
    )


class GroupSummaryResult(BaseModel):
    """Structured JSON schema returned by Gemini for on-demand anonymized group summaries."""

    main_topics_de: List[str] = Field(
        description="Die 2 bis 5 wichtigsten besprochenen Themen (anonymisiert, ohne echte Namen)."
    )
    overall_mood_de: str = Field(
        description="Kurze Beschreibung der Grundstimmung in der Gruppe (z.B. 'Freundlich und entspannt', 'Hektische Diskussion über Hausaufgaben', 'Angespannt')."
    )
    summary_text_de: str = Field(
        description="Fließtext-Zusammenfassung der diskutierten Inhalte auf Deutsch (ca. 3-6 Sätze), strikt anonymisiert ohne Wiedergabe ganzer Chatverläufe."
    )
    any_safety_concerns: bool = Field(
        description="True, falls in den zusammengefassten Nachrichten nebenbei Hinweise auf Mobbing oder problematische Inhalte aufgefallen sind."
    )
    safety_note_de: Optional[str] = Field(
        default=None,
        description="Optionaler Hinweis für die Eltern, falls any_safety_concerns=True ist.",
    )


class EphemeralMessage(BaseModel):
    """A single chat message kept strictly in RAM inside the sliding window buffer."""

    event_id: str
    sender_id: str
    sender_display_name: str
    text: str
    timestamp: datetime
    is_child: bool = False
    media_type: Optional[str] = None
