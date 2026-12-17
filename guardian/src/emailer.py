"""SMTP email notifications (HTML + plaintext) for Eywa parent alerts."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
import html
import logging
import os
import smtplib
import ssl
from typing import Optional

from src.bridge_detector import BridgedRoomInfo
from src.models import RiskCategory, SafetyAnalysisResult

logger = logging.getLogger(__name__)


def _wrap_html_email(title: str, badge_text: str, badge_bg: str, body_html: str, cta_label: str, cta_url: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="de">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:24px 12px;background:#fff8fb;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#0e0e11;line-height:1.55;">
  <div style="max-width:600px;margin:0 auto;background:#ffffff;border:3px solid #0e0e11;border-radius:16px;padding:24px;box-shadow:5px 5px 0 #0e0e11;">
    <div style="margin-bottom:14px;">
      <span style="display:inline-block;background:#ff2e93;color:#0e0e11;font-weight:900;font-size:18px;padding:4px 12px;border:2.5px solid #0e0e11;border-radius:10px;">eywa!</span>
      <span style="display:inline-block;margin-left:8px;background:{badge_bg};color:#0e0e11;font-weight:800;font-size:12px;padding:3px 10px;border:2px solid #0e0e11;border-radius:999px;">{html.escape(badge_text)}</span>
    </div>
    <h1 style="margin:0 0 14px 0;font-size:21px;line-height:1.25;color:#0e0e11;">{html.escape(title)}</h1>
    <div style="font-size:15px;color:#1f2937;">
      {body_html}
    </div>
    <div style="margin-top:22px;">
      <a href="{html.escape(cta_url)}" style="display:inline-block;background:#ff7a00;color:#0e0e11;text-decoration:none;font-weight:800;font-size:15px;padding:11px 18px;border:2.5px solid #0e0e11;border-radius:10px;">{html.escape(cta_label)}</a>
    </div>
    <hr style="border:none;border-top:1.5px solid #e5e7eb;margin:24px 0 12px;">
    <p style="margin:0;font-size:12px;color:#6b7280;">
      Du erhältst diese automatische Schutz-Benachrichtigung über <strong>eywa.chat</strong>.<br>
      Datenschutz-Hinweis: Es werden niemals vollständige Chatverläufe gespeichert oder versendet.
    </p>
  </div>
</body>
</html>"""


class EmailNotifier:
    """Sends HTML + plaintext alert emails to parents via SMTP (supports SSL 465 & STARTTLS 587)."""

    def __init__(
        self,
        host: str = "",
        port: int = 587,
        username: str = "",
        password: str = "",
        sender: str = "eywa! Jugendschutz <ey@eywa.chat>",
        dashboard_url: str = "https://eywa.chat/dashboard",
    ) -> None:
        self.host = host.strip()
        self.port = port
        self.username = username.strip()
        self.password = password
        self.sender = sender.strip() or "eywa! Jugendschutz <ey@eywa.chat>"
        self.dashboard_url = dashboard_url.rstrip("/")

    @classmethod
    def from_env(cls) -> "EmailNotifier":
        return cls(
            host=os.environ.get("SMTP_HOST", ""),
            port=int(os.environ.get("SMTP_PORT", "587") or "587"),
            username=os.environ.get("SMTP_USER", ""),
            password=os.environ.get("SMTP_PASSWORD", ""),
            sender=os.environ.get("SMTP_FROM", "eywa! Jugendschutz <ey@eywa.chat>"),
            dashboard_url=os.environ.get("DASHBOARD_URL", "https://eywa.chat/dashboard"),
        )

    @property
    def enabled(self) -> bool:
        return bool(self.host and self.username and self.password)

    def _send_sync(self, to_email: str, subject: str, text_body: str, html_body: str) -> None:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = self.sender
        msg["To"] = to_email
        msg["Date"] = formatdate(localtime=True)
        msg["Message-ID"] = make_msgid(domain="eywa.chat")
        msg.set_content(text_body)
        msg.add_alternative(html_body, subtype="html")

        context = ssl.create_default_context()
        if self.port == 465:
            with smtplib.SMTP_SSL(self.host, self.port, context=context, timeout=20) as server:
                server.login(self.username, self.password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(self.host, self.port, timeout=20) as server:
                server.ehlo()
                server.starttls(context=context)
                server.ehlo()
                server.login(self.username, self.password)
                server.send_message(msg)

    async def send_email(self, to_email: str, subject: str, text_body: str, html_body: str) -> bool:
        if not self.enabled or not to_email:
            return False
        try:
            await asyncio.to_thread(self._send_sync, to_email, subject, text_body, html_body)
            logger.info("E-Mail erfolgreich gesendet an %s (%s)", to_email, subject)
            return True
        except Exception as exc:  # noqa: BLE001
            logger.error("Fehler beim E-Mail-Versand an %s: %s", to_email, exc)
            return False

    async def send_new_room_email(
        self,
        to_email: str,
        child_name: str,
        info: BridgedRoomInfo,
    ) -> bool:
        participants_preview = ", ".join(info.ghost_display_names[:8]) or "Noch keine Details"
        if len(info.ghost_display_names) > 8:
            participants_preview += f" (+{len(info.ghost_display_names) - 8} weitere)"
        now_str = datetime.now(timezone.utc).strftime("%d.%m.%Y %H:%M UTC")

        subject = f"eywa! Neuer {info.chat_type_label_de} bei {child_name}: {info.display_name}"
        text_body = (
            f"Neuer {info.chat_type_label_de} bei {child_name} erkannt:\n\n"
            f"- Name / Kontakt: {info.display_name}\n"
            f"- Typ: {info.chat_type_label_de}\n"
            f"- Teilnehmerzahl: {info.total_member_count}\n"
            f"- Erkannte Kontakte: {participants_preview}\n"
            f"- Zeitpunkt: {now_str}\n\n"
            f"Tipp: Falls das ein Familienmitglied oder vertrauter Kontakt ist, kannst du ihn im Dashboard "
            f"mit einem Klick als 'Vertrauenswürdig' markieren: {self.dashboard_url}\n"
        )
        body_html = f"""
        <p>Bei <strong>{html.escape(child_name)}</strong> wurde ein neuer Chat erkannt:</p>
        <ul style="padding-left:18px;">
          <li><strong>Name / Kontakt:</strong> {html.escape(info.display_name)}</li>
          <li><strong>Typ:</strong> {html.escape(info.chat_type_label_de)}</li>
          <li><strong>Teilnehmerzahl:</strong> {info.total_member_count}</li>
          <li><strong>Erkannte Kontakte:</strong> {html.escape(participants_preview)}</li>
          <li><strong>Zeitpunkt:</strong> {now_str}</li>
        </ul>
        <p style="background:#ecfdf5;border:1.5px solid #0e0e11;border-radius:10px;padding:10px 12px;font-size:14px;">
          💚 <strong>Tipp:</strong> Handelt es sich um ein Familienmitglied (z. B. Mama, Papa, Oma)? Markiere den Chat einfach im Dashboard als <em>Vertrauenswürdig</em>, damit keine unnötigen Warnungen ausgelöst werden.
        </p>
        """
        html_body = _wrap_html_email(
            title=f"Neuer Chat bei {child_name}: {info.display_name}",
            badge_text="NEUER KONTAKT",
            badge_bg="#ff7a00",
            body_html=body_html,
            cta_label="💚 Im Dashboard verwalten",
            cta_url=self.dashboard_url,
        )
        return await self.send_email(to_email, subject, text_body, html_body)

    async def send_safety_alert_email(
        self,
        to_email: str,
        child_name: str,
        info: BridgedRoomInfo,
        result: SafetyAnalysisResult,
        cooldown_days: int = 14,
    ) -> bool:
        sev_labels = {
            "low": "Niedrig",
            "medium": "Mittel",
            "high": "Hoch",
            "critical": "KRITISCH",
        }
        sev_text = sev_labels.get(result.severity, result.severity.upper())

        cat_labels = []
        for cat in result.categories:
            try:
                cat_labels.append(RiskCategory(cat).label_de)
            except ValueError:
                cat_labels.append(cat)
        categories_str = ", ".join(cat_labels) or "Auffälliger Inhalt"

        excerpts_text = "\n\n".join(
            f"  > {ex.anonymized_sender}: \"{ex.excerpt}\"\n  > (Grund: {ex.reason})"
            for ex in result.excerpts[:3]
        ) or "(Keine wörtlichen Auszüge beigefügt)"

        excerpts_html = "".join(
            f"""<blockquote style="margin:8px 0;padding:10px 12px;background:#fff0f6;border-left:4px solid #ff2e93;border-radius:6px;">
              <strong>{html.escape(ex.anonymized_sender)}:</strong> „{html.escape(ex.excerpt)}“<br>
              <span style="font-size:13px;color:#526077;">Grund: {html.escape(ex.reason)}</span>
            </blockquote>"""
            for ex in result.excerpts[:3]
        ) or "<p><em>Keine wörtlichen Auszüge beigefügt.</em></p>"

        cooldown_text = (
            f"\nHinweis: Automatische Warnungen für diesen Chat sind jetzt für {cooldown_days} Tage pausiert.\n"
            if cooldown_days > 0
            else ""
        )
        cooldown_html = (
            f'<p style="font-size:13px;color:#526077;">🔕 Automatische Warnungen für diesen Chat sind jetzt für {cooldown_days} Tage pausiert.</p>'
            if cooldown_days > 0
            else ""
        )

        subject = f"🚨 eywa! Jugendschutz-Warnung für {child_name} ({info.display_name})"
        text_body = (
            f"Jugendschutz-Warnung für {child_name}\n\n"
            f"- Chat / Raum: {info.display_name} ({info.chat_type_label_de})\n"
            f"- Schweregrad: {sev_text}\n"
            f"- Kategorie(n): {categories_str}\n\n"
            f"KI-Einschätzung:\n{result.summary_de}\n\n"
            f"Relevante Textauszüge (anonymisiert):\n{excerpts_text}\n\n"
            f"Empfehlung für Eltern:\n{result.parent_advice_de}\n"
            f"{cooldown_text}\n"
            f"Dashboard öffnen: {self.dashboard_url}\n"
        )
        body_html = f"""
        <ul style="padding-left:18px;">
          <li><strong>Chat / Raum:</strong> {html.escape(info.display_name)} ({html.escape(info.chat_type_label_de)})</li>
          <li><strong>Schweregrad:</strong> {html.escape(sev_text)}</li>
          <li><strong>Kategorie(n):</strong> {html.escape(categories_str)}</li>
        </ul>
        <h3 style="margin:16px 0 6px;font-size:16px;">KI-Einschätzung</h3>
        <p style="margin-top:0;">{html.escape(result.summary_de)}</p>
        <h3 style="margin:16px 0 6px;font-size:16px;">Relevante Textauszüge (anonymisiert)</h3>
        {excerpts_html}
        <div style="margin-top:14px;padding:12px;background:#fff0e0;border:1.5px solid #0e0e11;border-radius:10px;">
          <strong>💡 Empfehlung für Eltern:</strong><br>
          {html.escape(result.parent_advice_de)}
        </div>
        {cooldown_html}
        """
        html_body = _wrap_html_email(
            title=f"Jugendschutz-Warnung für {child_name}",
            badge_text=f"WARNUNG · {sev_text.upper()}",
            badge_bg="#ff2e93",
            body_html=body_html,
            cta_label="🛡️ Eywa-Dashboard öffnen",
            cta_url=self.dashboard_url,
        )
        return await self.send_email(to_email, subject, text_body, html_body)

    async def send_whatsapp_disconnected_email(
        self,
        to_email: str,
        child_name: str,
        child_id: str = "",
    ) -> bool:
        """Notifies parents when a child's WhatsApp bridge link was removed or expired."""
        if not self.enabled or not to_email:
            return False

        now_str = datetime.now(timezone.utc).strftime("%d.%m.%Y %H:%M UTC")
        cta_url = f"{self.dashboard_url}?child={child_id}" if child_id else self.dashboard_url
        subject = f"⚠️ eywa! Hinweis: WhatsApp-Schutz für {child_name} wurde getrennt"
        text_body = (
            f"Hallo!\n\n"
            f"Die WhatsApp-Verbindung für {child_name} wurde getrennt ({now_str}).\n"
            f"Solange WhatsApp nicht wieder verknüpft ist, kann eywa! keine neuen Nachrichten oder Kontakte prüfen.\n\n"
            f"Mögliche Ursachen:\n"
            f"- Das verknüpfte Gerät „Eywa Safe Messenger“ wurde in WhatsApp entfernt / abgemeldet.\n"
            f"- Bei Nutzung von Element X (Modus 2) war die WhatsApp-App länger als 14 Tage komplett offline.\n\n"
            f"So stellst du den Schutz wieder her:\n"
            f"Öffne das eywa!-Dashboard und scanne den WhatsApp QR-Code einfach erneut:\n"
            f"{cta_url}\n"
        )
        body_html = f"""
        <p style="margin-top:0;">
          Die WhatsApp-Verbindung für <strong>{html.escape(child_name)}</strong> wurde getrennt
          <span style="color:#526077;">({html.escape(now_str)})</span>.
        </p>
        <p>
          Solange WhatsApp nicht wieder verknüpft ist, ist der <strong>KI-Jugendschutz pausiert</strong> —
          neue Kontakte und Nachrichten werden aktuell nicht geprüft.
        </p>
        <div style="margin:14px 0;padding:12px;background:#fff0e0;border:1.5px solid #0e0e11;border-radius:10px;">
          <strong>Mögliche Ursachen:</strong>
          <ul style="margin:6px 0 0;padding-left:18px;">
            <li>Das verknüpfte Gerät <em>„Eywa Safe Messenger“</em> wurde in WhatsApp auf dem Handy entfernt.</li>
            <li>Im Modus 2 (Element X) war die originale WhatsApp-App länger als <strong>14 Tage</strong> komplett offline.</li>
          </ul>
        </div>
        <p style="margin-bottom:0;">
          Sprich kurz mit {html.escape(child_name)} und verknüpfe WhatsApp im Dashboard mit einem QR-Scan einfach wieder neu.
        </p>
        """
        html_body = _wrap_html_email(
            title=f"WhatsApp-Verbindung für {child_name} getrennt",
            badge_text="VERBINDUNG GETRENNT",
            badge_bg="#ff7a00",
            body_html=body_html,
            cta_label="📷 Jetzt im Dashboard neu verknüpfen",
            cta_url=cta_url,
        )
        return await self.send_email(to_email, subject, text_body, html_body)
