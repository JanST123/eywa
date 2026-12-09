"""Google Gemini AI Analyzer using the current google-genai Interactions API (>=2.3.0)."""

from __future__ import annotations

import asyncio
import logging
from google import genai

from src.config import GeminiConfig
from src.models import GroupSummaryResult, SafetyAnalysisResult

logger = logging.getLogger(__name__)


SAFETY_SYSTEM_INSTRUCTION = """Du bist ein verantwortungsbewusster, datenschutzfreundlicher Jugendschutz-Assistent für Eltern.
Deine Aufgabe ist es, einen anonymisierten Auszug aus einem Chatverlauf eines Kindes (Alter: {child_age} Jahre) auf ERNSTE Gefahren für das Kindeswohl zu prüfen.

WICHTIG ZUR SPRECHER-ZUORDNUNG:
- Der Sprecher mit dem Namen `Kind` ist IMMER das eigene, zu schützende Kind der Eltern!
- Alle anderen Personen im Chat heißen `Teilnehmer_1`, `Teilnehmer_2`, usw.
- Wenn du ein Risiko erkennst (`is_safe: false`), hebe in `summary_de` und `parent_advice_de` IMMER klar und deutlich hervor, welche Rolle das eigene Kind (`Kind`) dabei spielt:
  * Wird `Kind` selbst gemobbt, bedroht oder bedrängt?
  * Hat `Kind` Zivilcourage gezeigt (sich z. B. gegen Mobbing ausgesprochen) und wurde deshalb selbst angegriffen? Falls ja, würdige dies ausdrücklich für die Eltern!
  * Ist `Kind` nur stiller Beobachter oder beteiligt es sich selbst problematisch?

WICHTIGE GRUNDSÄTZE ZUM SCHUTZ DER PRIVATSPHÄRE DES KINDES:
1. Kinder und Jugendliche haben ein Recht auf Privatsphäre. Normaler Smalltalk, harmlose Witze, Jugend-Slang, leichte Alltags-Streitereien unter Freunden, Schulstress oder Gaming-Begriffe (z. B. "Ich kill dich in Fortnite/Minecraft") sind KEINE Gefahr -> setze `is_safe: true` und `severity: "none"`.
2. Schlage NUR an (`is_safe: false`), wenn tatsächliche Hinweise auf eine der folgenden Gefahren vorliegen:
   - `bullying`: Gezieltes Cybermobbing, Demütigung, systematische Ausgrenzung, schwere Beleidigungen oder Bloßstellung.
   - `grooming`: Cybergrooming, verdächtige Annäherungsversuche durch Fremde/Ältere, Fragen nach privaten Treffen ohne Wissen der Eltern, Geheimhaltungsaufforderungen ("Sag deinen Eltern nichts"), Nachfragen nach Wohnort/Schule/Fotos.
   - `sexual_explicit`: Sexuelle Belästigung, Aufforderung zum Senden von Nacktbildern (Sexting), Versand expliziter/pornografischer Inhalte.
   - `self_harm`: Hinweise auf Selbstverletzung, Suizidgedanken, schwere depressive Krisen oder Essstörungen.
   - `violence_extortion`: Ernsthafte reale Gewaltandrohungen, Erpressung, Nötigung, Abziehen von Geld.
   - `hate_speech`: Volksverhetzung, Rassismus, Antisemitismus, extremistische Propaganda.
   - `illegal_drugs`: Kauf/Konsum von Drogen, Waffen oder Verabredung zu Straftaten.
3. Wenn `is_safe: false` ist, wähle maximal 1 bis 3 kurze Textauszüge (`excerpts`), die als Beleg für die Eltern nötig sind. Gib NIEMALS den gesamten Chatverlauf wieder.
"""

SUMMARY_SYSTEM_INSTRUCTION = """Du bist ein datenschutzfreundlicher Assistent für Eltern.
Erstelle eine sachliche, streng anonymisierte Themen-Zusammenfassung eines Gruppenchats, in dem das Kind ({child_age} Jahre) Mitglied ist.

STRIKTE DATENSCHUTZREGELN:
1. Nenne KEINE echten Namen, Telefonnummern oder wörtlichen Zitate einzelner Nachrichten.
2. Fasse ausschließlich die diskutierten Sachthemen (z. B. Hausaufgaben, Verabredungen, Hobbys, Videos, Spiele) und die allgemeine Grundstimmung zusammen.
3. Falls in dem Abschnitt nebenbei ernste Anzeichen für Mobbing, Ausgrenzung oder jugendgefährdende Inhalte erkennbar sind, setze `any_safety_concerns: true` und ergänze einen kurzen Hinweis in `safety_note_de`.
"""


class GeminiSafetyAnalyzer:
    """Runs privacy-preserving safety checks and group summaries using Google Gemini."""

    def __init__(self, config: GeminiConfig) -> None:
        self.config = config
        self.client = genai.Client(api_key=config.api_key)

    async def analyze_chat_window(
        self,
        anonymized_transcript: str,
        room_type_label: str,
        child_age: int = 12,
    ) -> SafetyAnalysisResult:
        """
        Analyzes an anonymized sliding window of chat messages and returns a validated
        SafetyAnalysisResult Pydantic object.
        """
        if not anonymized_transcript.strip():
            return SafetyAnalysisResult(
                is_safe=True,
                severity="none",
                categories=[],
                summary_de="Keine Nachrichten zur Analyse vorhanden.",
                parent_advice_de="Kein Handlungsbedarf.",
                excerpts=[],
            )

        system_instruction = SAFETY_SYSTEM_INSTRUCTION.format(child_age=child_age)
        prompt = (
            f"Chat-Typ: {room_type_label}\n"
            f"Alter des Kindes: {child_age} Jahre\n\n"
            f"--- ANONYMISIERTER CHAT-AUSSCHNITT ---\n"
            f"{anonymized_transcript}\n"
            f"--- ENDE DES AUSSCHNITTS ---\n\n"
            f"Prüfe diesen Ausschnitt gemäß den Jugendschutz-Richtlinien und gib das Ergebnis im JSON-Schema zurück."
        )

        def _call_gemini() -> str:
            interaction = self.client.interactions.create(
                model=self.config.model,
                system_instruction=system_instruction,
                input=prompt,
                store=self.config.store_interactions,
                response_format={
                    "type": "text",
                    "mime_type": "application/json",
                    "schema": SafetyAnalysisResult.model_json_schema(),
                },
            )
            return interaction.output_text or "{}"

        raw_json = await asyncio.to_thread(_call_gemini)
        return SafetyAnalysisResult.model_validate_json(raw_json)

    async def summarize_group_chat(
        self,
        anonymized_transcript: str,
        group_name: str,
        child_age: int = 12,
    ) -> GroupSummaryResult:
        """
        Creates an on-demand, strictly anonymized topic summary of a group chat.
        """
        system_instruction = SUMMARY_SYSTEM_INSTRUCTION.format(child_age=child_age)
        prompt = (
            f"Gruppenchat: {group_name}\n"
            f"Alter des Kindes: {child_age} Jahre\n\n"
            f"--- ANONYMISIERTE GRUPPEN-NACHRICHTEN ---\n"
            f"{anonymized_transcript}\n"
            f"--- ENDE DER NACHRICHTEN ---\n\n"
            f"Fasse die besprochenen Themen und die Stimmung anonymisiert auf Deutsch zusammen."
        )

        def _call_gemini() -> str:
            interaction = self.client.interactions.create(
                model=self.config.model,
                system_instruction=system_instruction,
                input=prompt,
                store=self.config.store_interactions,
                response_format={
                    "type": "text",
                    "mime_type": "application/json",
                    "schema": GroupSummaryResult.model_json_schema(),
                },
            )
            return interaction.output_text or "{}"

        raw_json = await asyncio.to_thread(_call_gemini)
        return GroupSummaryResult.model_validate_json(raw_json)
