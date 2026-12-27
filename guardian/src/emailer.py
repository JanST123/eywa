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
        language: str = "de",
    ) -> bool:
        is_en = (language or "de").lower().startswith("en")
        participants_preview = ", ".join(info.ghost_display_names[:8]) or (
            "No details yet" if is_en else "Noch keine Details"
        )
        if len(info.ghost_display_names) > 8:
            more = f" (+{len(info.ghost_display_names) - 8} more)" if is_en else f" (+{len(info.ghost_display_names) - 8} weitere)"
            participants_preview += more
        now_str = datetime.now(timezone.utc).strftime("%d.%m.%Y %H:%M UTC")

        if is_en:
            chat_type = f"{info.bridge_network} Group Chat" if info.is_group_chat else f"{info.bridge_network} Direct Chat"
            subject = f"eywa! New {chat_type} for {child_name}: {info.display_name}"
            text_body = (
                f"New {chat_type} detected for {child_name}:\n\n"
                f"- Name / Contact: {info.display_name}\n"
                f"- Type: {chat_type}\n"
                f"- Participants: {info.total_member_count}\n"
                f"- Detected contacts: {participants_preview}\n"
                f"- Time: {now_str}\n\n"
                f"Tip: If this is a family member or trusted contact, mark them as 'Trusted' in the dashboard "
                f"with one click: {self.dashboard_url}\n"
            )
            body_html = f"""
            <p>A new chat was detected for <strong>{html.escape(child_name)}</strong>:</p>
            <ul style="padding-left:18px;">
              <li><strong>Name / Contact:</strong> {html.escape(info.display_name)}</li>
              <li><strong>Type:</strong> {html.escape(chat_type)}</li>
              <li><strong>Participants:</strong> {info.total_member_count}</li>
              <li><strong>Detected contacts:</strong> {html.escape(participants_preview)}</li>
              <li><strong>Time:</strong> {now_str}</li>
            </ul>
            <p style="background:#ecfdf5;border:1.5px solid #0e0e11;border-radius:10px;padding:10px 12px;font-size:14px;">
              💚 <strong>Tip:</strong> Is this a family member (e.g. Mom, Dad, Grandma)? Simply mark the chat as <em>Trusted</em> in the dashboard to avoid unnecessary alerts.
            </p>
            """
            html_body = _wrap_html_email(
                title=f"New chat for {child_name}: {info.display_name}",
                badge_text="NEW CONTACT",
                badge_bg="#ff7a00",
                body_html=body_html,
                cta_label="💚 Manage in Dashboard",
                cta_url=self.dashboard_url,
            )
            return await self.send_email(to_email, subject, text_body, html_body)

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
        language: str = "de",
    ) -> bool:
        is_en = (language or "de").lower().startswith("en")
        sev_labels = (
            {"low": "Low", "medium": "Medium", "high": "High", "critical": "CRITICAL"}
            if is_en
            else {"low": "Niedrig", "medium": "Mittel", "high": "Hoch", "critical": "KRITISCH"}
        )
        sev_text = sev_labels.get(result.severity, result.severity.upper())

        cat_labels = []
        for cat in result.categories:
            try:
                cat_labels.append(RiskCategory(cat).label("en" if is_en else "de"))
            except ValueError:
                cat_labels.append(cat)
        categories_str = ", ".join(cat_labels) or ("Flagged Content" if is_en else "Auffälliger Inhalt")

        if is_en:
            chat_type = f"{info.bridge_network} Group Chat" if info.is_group_chat else f"{info.bridge_network} Direct Chat"
            excerpts_text = "\n\n".join(
                f"  > {ex.anonymized_sender}: \"{ex.excerpt}\"\n  > (Reason: {ex.reason})"
                for ex in result.excerpts[:3]
            ) or "(No verbatim excerpts included)"
            excerpts_html = "".join(
                f"""<blockquote style="margin:8px 0;padding:10px 12px;background:#fff0f6;border-left:4px solid #ff2e93;border-radius:6px;">
                  <strong>{html.escape(ex.anonymized_sender)}:</strong> “{html.escape(ex.excerpt)}”<br>
                  <span style="font-size:13px;color:#526077;">Reason: {html.escape(ex.reason)}</span>
                </blockquote>"""
                for ex in result.excerpts[:3]
            ) or "<p><em>No verbatim excerpts included.</em></p>"
            cooldown_text = (
                f"\nNote: Automatic alerts for this chat are now paused for {cooldown_days} days.\n"
                if cooldown_days > 0
                else ""
            )
            cooldown_html = (
                f'<p style="font-size:13px;color:#526077;">🔕 Automatic alerts for this chat are now paused for {cooldown_days} days.</p>'
                if cooldown_days > 0
                else ""
            )
            subject = f"🚨 eywa! Child Safety Alert for {child_name} ({info.display_name})"
            text_body = (
                f"Child Safety Alert for {child_name}\n\n"
                f"- Chat / Room: {info.display_name} ({chat_type})\n"
                f"- Severity: {sev_text}\n"
                f"- Category(ies): {categories_str}\n\n"
                f"AI Assessment:\n{result.summary_de}\n\n"
                f"Relevant Excerpts (anonymized):\n{excerpts_text}\n\n"
                f"Advice for Parents:\n{result.parent_advice_de}\n"
                f"{cooldown_text}\n"
                f"Open Dashboard: {self.dashboard_url}\n"
            )
            body_html = f"""
            <ul style="padding-left:18px;">
              <li><strong>Chat / Room:</strong> {html.escape(info.display_name)} ({html.escape(chat_type)})</li>
              <li><strong>Severity:</strong> {html.escape(sev_text)}</li>
              <li><strong>Category(ies):</strong> {html.escape(categories_str)}</li>
            </ul>
            <h3 style="margin:16px 0 6px;font-size:16px;">AI Assessment</h3>
            <p style="margin-top:0;">{html.escape(result.summary_de)}</p>
            <h3 style="margin:16px 0 6px;font-size:16px;">Relevant Excerpts (anonymized)</h3>
            {excerpts_html}
            <div style="margin-top:14px;padding:12px;background:#fff0e0;border:1.5px solid #0e0e11;border-radius:10px;">
              <strong>💡 Advice for Parents:</strong><br>
              {html.escape(result.parent_advice_de)}
            </div>
            {cooldown_html}
            """
            html_body = _wrap_html_email(
                title=f"Child Safety Alert for {child_name}",
                badge_text=f"ALERT · {sev_text.upper()}",
                badge_bg="#ff2e93",
                body_html=body_html,
                cta_label="🛡️ Open Eywa Dashboard",
                cta_url=self.dashboard_url,
            )
            return await self.send_email(to_email, subject, text_body, html_body)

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
        language: str = "de",
    ) -> bool:
        """Notifies parents when a child's WhatsApp bridge link was removed or expired."""
        if not self.enabled or not to_email:
            return False

        is_en = (language or "de").lower().startswith("en")
        now_str = datetime.now(timezone.utc).strftime("%d.%m.%Y %H:%M UTC")
        cta_url = f"{self.dashboard_url}?child={child_id}" if child_id else self.dashboard_url

        if is_en:
            subject = f"⚠️ eywa! Notice: WhatsApp protection for {child_name} was disconnected"
            text_body = (
                f"Hello!\n\n"
                f"The WhatsApp connection for {child_name} was disconnected ({now_str}).\n"
                f"While WhatsApp is unlinked, eywa! cannot check new messages or contacts.\n\n"
                f"Possible reasons:\n"
                f"- The linked device 'Eywa Safe Messenger' was removed in WhatsApp on the child's phone.\n"
                f"- In Mode 2 (Element X), the WhatsApp app was offline for more than 14 days.\n\n"
                f"How to restore protection:\n"
                f"Open the eywa! dashboard and scan the WhatsApp QR code again:\n"
                f"{cta_url}\n"
            )
            body_html = f"""
            <p style="margin-top:0;">
              The WhatsApp connection for <strong>{html.escape(child_name)}</strong> was disconnected
              <span style="color:#526077;">({html.escape(now_str)})</span>.
            </p>
            <p>
              While WhatsApp is unlinked, <strong>AI child protection is paused</strong> —
              new contacts and messages are currently not being checked.
            </p>
            <div style="margin:14px 0;padding:12px;background:#fff0e0;border:1.5px solid #0e0e11;border-radius:10px;">
              <strong>Possible reasons:</strong>
              <ul style="margin:6px 0 0;padding-left:18px;">
                <li>The linked device <em>“Eywa Safe Messenger”</em> was removed in WhatsApp on the phone.</li>
                <li>In Mode 2 (Element X), the original WhatsApp app was offline for more than <strong>14 days</strong>.</li>
              </ul>
            </div>
            <p style="margin-bottom:0;">
              Talk briefly with {html.escape(child_name)} and re-link WhatsApp via QR code in the dashboard.
            </p>
            """
            html_body = _wrap_html_email(
                title=f"WhatsApp connection for {child_name} disconnected",
                badge_text="DISCONNECTED",
                badge_bg="#ff7a00",
                body_html=body_html,
                cta_label="📷 Re-link in Dashboard",
                cta_url=cta_url,
            )
            return await self.send_email(to_email, subject, text_body, html_body)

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
