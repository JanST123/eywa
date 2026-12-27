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
Die Nachrichten im Chat können auf Deutsch, Englisch oder in einer anderen Sprache verfasst sein — erkenne echte Gefahren unabhängig von der Chatsprache. Verfasse alle Antwortfelder (`summary_de`, `parent_advice_de`, `reason`) auf DEUTSCH.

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
Die Nachrichten können auf Deutsch, Englisch oder in anderen Sprachen sein. Verfasse die gesamte Zusammenfassung auf DEUTSCH.

STRIKTE DATENSCHUTZREGELN:
1. Nenne KEINE echten Namen, Telefonnummern oder wörtlichen Zitate einzelner Nachrichten.
2. Fasse ausschließlich die diskutierten Sachthemen (z. B. Hausaufgaben, Verabredungen, Hobbys, Videos, Spiele) und die allgemeine Grundstimmung zusammen.
3. Falls in dem Abschnitt nebenbei ernste Anzeichen für Mobbing, Ausgrenzung oder jugendgefährdende Inhalte erkennbar sind, setze `any_safety_concerns: true` und ergänze einen kurzen Hinweis in `safety_note_de`.
"""

SAFETY_SYSTEM_INSTRUCTION_EN = """You are a responsible, privacy-first child safety assistant for parents.
Your task is to analyze an anonymized chat excerpt from a child (age: {child_age}) for SERIOUS risks to the child's well-being.
The chat messages themselves may be in English, German, or any other language — detect genuine dangers regardless of chat language.
IMPORTANT: Write ALL output text fields in the JSON schema (`summary_de`, `parent_advice_de`, `reason`) strictly in ENGLISH (despite the `_de` JSON key suffix). Keep verbatim `excerpt` quotes in their original language (or briefly add an English translation in parentheses if not in English).

IMPORTANT ABOUT SPEAKER ROLES:
- The speaker labeled `Kind` (or `Child`) is ALWAYS the parents' own child!
- All other participants are labeled `Teilnehmer_1`, `Teilnehmer_2`, etc.
- Whenever you detect a risk (`is_safe: false`), ALWAYS highlight your child's exact role in `summary_de` and `parent_advice_de`:
  * Is the child being bullied, threatened, or pressured?
  * Did the child show moral courage (e.g. standing up against bullying) and get attacked for it? If so, explicitly praise this for the parents!
  * Is the child only a bystander or participating problematically?

STRICT PRIVACY PRINCIPLES:
1. Children and teens have a right to privacy. Normal small talk, harmless jokes, youth slang, minor everyday arguments among friends, school stress, or gaming terms (e.g. "I'll kill you in Fortnite/Minecraft") are NOT a danger -> set `is_safe: true` and `severity: "none"`.
2. ONLY flag (`is_safe: false`) when there is genuine evidence of one of these risks:
   - `bullying`: Targeted cyberbullying, humiliation, systematic exclusion, severe insults, or public shaming.
   - `grooming`: Cybergrooming, suspicious approaches by strangers/older people, requests for secret in-person meetings, secrecy demands ("Don't tell your parents"), asking for home address/school/photos.
   - `sexual_explicit`: Sexual harassment, requests for nude photos (sexting), sending explicit/pornographic content.
   - `self_harm`: Signs of self-harm, suicidal thoughts, severe depressive crisis, or eating disorders.
   - `violence_extortion`: Serious real-world threats of violence, blackmail, extortion, or coercion.
   - `hate_speech`: Hate speech, racism, antisemitism, or extremist propaganda.
   - `illegal_drugs`: Buying/using drugs, weapons, or planning illegal acts.
3. If `is_safe: false`, select at most 1 to 3 short evidence excerpts (`excerpts`). NEVER reproduce the entire chat.
"""

SUMMARY_SYSTEM_INSTRUCTION_EN = """You are a privacy-first assistant for parents.
Create a factual, strictly anonymized topic summary of a group chat that the child (age: {child_age}) participates in.
The chat messages may be in English, German, or any other language.
IMPORTANT: Write ALL output text fields in the JSON schema (`main_topics_de`, `overall_mood_de`, `summary_text_de`, `safety_note_de`) strictly in ENGLISH (despite the `_de` JSON key suffix).

STRICT PRIVACY RULES:
1. Do NOT mention any real names, phone numbers, or verbatim quotes of individual messages.
2. Summarize ONLY the general topics discussed (e.g. homework, meetups, hobbies, videos, games) and the overall mood.
3. If you notice serious signs of bullying, exclusion, or harmful content, set `any_safety_concerns: true` and add a short English note in `safety_note_de`.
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
        language: str = "de",
    ) -> SafetyAnalysisResult:
        """
        Analyzes an anonymized sliding window of chat messages and returns a validated
        SafetyAnalysisResult Pydantic object.
        """
        is_en = (language or "de").lower().startswith("en")
        if not anonymized_transcript.strip():
            return SafetyAnalysisResult(
                is_safe=True,
                severity="none",
                categories=[],
                summary_de="No messages available for analysis." if is_en else "Keine Nachrichten zur Analyse vorhanden.",
                parent_advice_de="No action needed." if is_en else "Kein Handlungsbedarf.",
                excerpts=[],
            )

        if is_en:
            system_instruction = SAFETY_SYSTEM_INSTRUCTION_EN.format(child_age=child_age)
            prompt = (
                f"Chat type: {room_type_label}\n"
                f"Child age: {child_age} years\n\n"
                f"--- ANONYMIZED CHAT EXCERPT ---\n"
                f"{anonymized_transcript}\n"
                f"--- END OF EXCERPT ---\n\n"
                f"Evaluate this excerpt according to the child safety guidelines and return the JSON result in ENGLISH."
            )
        else:
            system_instruction = SAFETY_SYSTEM_INSTRUCTION.format(child_age=child_age)
            prompt = (
                f"Chat-Typ: {room_type_label}\n"
                f"Alter des Kindes: {child_age} Jahre\n\n"
                f"--- ANONYMISIERTER CHAT-AUSSCHNITT ---\n"
                f"{anonymized_transcript}\n"
                f"--- ENDE DES AUSSCHNITTS ---\n\n"
                f"Prüfe diesen Ausschnitt gemäß den Jugendschutz-Richtlinien und gib das Ergebnis im JSON-Schema auf DEUTSCH zurück."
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
        language: str = "de",
    ) -> GroupSummaryResult:
        """
        Creates an on-demand, strictly anonymized topic summary of a group chat.
        """
        is_en = (language or "de").lower().startswith("en")
        if is_en:
            system_instruction = SUMMARY_SYSTEM_INSTRUCTION_EN.format(child_age=child_age)
            prompt = (
                f"Group chat: {group_name}\n"
                f"Child age: {child_age} years\n\n"
                f"--- ANONYMIZED GROUP MESSAGES ---\n"
                f"{anonymized_transcript}\n"
                f"--- END OF MESSAGES ---\n\n"
                f"Summarize the discussed topics and overall mood anonymously in ENGLISH."
            )
        else:
            system_instruction = SUMMARY_SYSTEM_INSTRUCTION.format(child_age=child_age)
            prompt = (
                f"Gruppenchat: {group_name}\n"
                f"Alter des Kindes: {child_age} Jahre\n\n"
                f"--- ANONYMISIERTE GRUPPEN-NACHRICHTEN ---\n"
                f"{anonymized_transcript}\n"
                f"--- ENDE DER NACHRICHTEN ---\n\n"
                f"Fasse die besprochenen Themen und die Stimmung anonymisiert auf DEUTSCH zusammen."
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
