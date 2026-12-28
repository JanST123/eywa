"""Lightweight, zero-dependency Prometheus metrics exporter for eywa-guardian.

Exposes strictly aggregated operational & adoption metrics (zero PII, zero message contents)
on the ClusterIP-only internal HTTP endpoint (:8081/metrics).
"""

from __future__ import annotations

import logging
from typing import Dict, Optional, Tuple

import asyncpg

logger = logging.getLogger(__name__)


class GuardianMetrics:
    """In-memory Prometheus counters + live PostgreSQL adoption gauges."""

    def __init__(self) -> None:
        self.messages_received_total: int = 0
        self.ai_scans_total: Dict[str, int] = {"ok": 0, "error": 0}
        self.ai_messages_analyzed_total: int = 0
        self.ai_scan_duration_seconds_sum: float = 0.0
        self.ai_scan_duration_seconds_count: int = 0
        self.ai_summaries_total: Dict[str, int] = {"ok": 0, "error": 0}
        self.alerts_sent_total: Dict[str, int] = {
            "low": 0,
            "medium": 0,
            "high": 0,
            "critical": 0,
        }
        self.new_room_notifications_total: int = 0
        self.emails_sent_total: Dict[Tuple[str, str], int] = {
            ("alert", "ok"): 0,
            ("alert", "error"): 0,
            ("new_room", "ok"): 0,
            ("new_room", "error"): 0,
        }
        self.bridge_status_events_total: Dict[str, int] = {}
        self.unhealthy_bridge_logins: set[str] = set()

    def inc_message_received(self) -> None:
        self.messages_received_total += 1

    def record_ai_scan(self, ok: bool, message_count: int, duration_seconds: float) -> None:
        key = "ok" if ok else "error"
        self.ai_scans_total[key] = self.ai_scans_total.get(key, 0) + 1
        if ok:
            self.ai_messages_analyzed_total += max(0, int(message_count))
        self.ai_scan_duration_seconds_sum += max(0.0, float(duration_seconds))
        self.ai_scan_duration_seconds_count += 1

    def inc_ai_summary(self, ok: bool) -> None:
        key = "ok" if ok else "error"
        self.ai_summaries_total[key] = self.ai_summaries_total.get(key, 0) + 1

    def inc_alert_sent(self, severity: str) -> None:
        sev = (severity or "medium").lower()
        self.alerts_sent_total[sev] = self.alerts_sent_total.get(sev, 0) + 1

    def inc_new_room_notification(self) -> None:
        self.new_room_notifications_total += 1

    def inc_email_sent(self, email_type: str, ok: bool) -> None:
        key = (email_type, "ok" if ok else "error")
        self.emails_sent_total[key] = self.emails_sent_total.get(key, 0) + 1

    def record_bridge_status(self, state_event: str, login_key: str) -> None:
        sev = (state_event or "UNKNOWN").upper()
        self.bridge_status_events_total[sev] = self.bridge_status_events_total.get(sev, 0) + 1
        if sev in ("UNKNOWN_ERROR", "BAD_CREDENTIALS", "TRANSIENT_DISCONNECT"):
            if login_key:
                self.unhealthy_bridge_logins.add(login_key)
        elif sev in ("CONNECTED", "LOGGED_OUT", "UNCONFIGURED"):
            self.unhealthy_bridge_logins.discard(login_key)

    async def render_prometheus(
        self,
        pool: Optional[asyncpg.Pool],
        active_observers: int,
    ) -> str:
        lines = [
            "# HELP eywa_guardian_up Whether eywa-guardian is running.",
            "# TYPE eywa_guardian_up gauge",
            "eywa_guardian_up 1",
            "",
            "# HELP eywa_active_observers Number of active child Matrix observer loops.",
            "# TYPE eywa_active_observers gauge",
            f"eywa_active_observers {active_observers}",
            "",
            "# HELP eywa_messages_received_total Total decrypted messages received into RAM buffer.",
            "# TYPE eywa_messages_received_total counter",
            f"eywa_messages_received_total {self.messages_received_total}",
            "",
            "# HELP eywa_ai_scans_total Total Gemini safety scans executed.",
            "# TYPE eywa_ai_scans_total counter",
            f'eywa_ai_scans_total{{status="ok"}} {self.ai_scans_total.get("ok", 0)}',
            f'eywa_ai_scans_total{{status="error"}} {self.ai_scans_total.get("error", 0)}',
            "",
            "# HELP eywa_ai_messages_analyzed_total Total messages analyzed by Gemini safety scans.",
            "# TYPE eywa_ai_messages_analyzed_total counter",
            f"eywa_ai_messages_analyzed_total {self.ai_messages_analyzed_total}",
            "",
            "# HELP eywa_ai_scan_duration_seconds_sum Total time spent in Gemini safety scans in seconds.",
            "# TYPE eywa_ai_scan_duration_seconds_sum counter",
            f"eywa_ai_scan_duration_seconds_sum {self.ai_scan_duration_seconds_sum:.6f}",
            "# HELP eywa_ai_scan_duration_seconds_count Total number of timed Gemini safety scans.",
            "# TYPE eywa_ai_scan_duration_seconds_count counter",
            f"eywa_ai_scan_duration_seconds_count {self.ai_scan_duration_seconds_count}",
            "",
            "# HELP eywa_ai_summaries_total Total anonymized group summaries generated by Gemini.",
            "# TYPE eywa_ai_summaries_total counter",
            f'eywa_ai_summaries_total{{status="ok"}} {self.ai_summaries_total.get("ok", 0)}',
            f'eywa_ai_summaries_total{{status="error"}} {self.ai_summaries_total.get("error", 0)}',
            "",
            "# HELP eywa_alerts_sent_total Total child-safety alerts sent to parents by severity.",
            "# TYPE eywa_alerts_sent_total counter",
        ]
        for sev in ("low", "medium", "high", "critical"):
            lines.append(f'eywa_alerts_sent_total{{severity="{sev}"}} {self.alerts_sent_total.get(sev, 0)}')

        lines.extend([
            "",
            "# HELP eywa_new_room_notifications_total Total new contact/group notifications sent to parents.",
            "# TYPE eywa_new_room_notifications_total counter",
            f"eywa_new_room_notifications_total {self.new_room_notifications_total}",
            "",
            "# HELP eywa_emails_sent_total Total SMTP notification emails attempted by type and status.",
            "# TYPE eywa_emails_sent_total counter",
        ])
        for (etype, status), val in sorted(self.emails_sent_total.items()):
            lines.append(f'eywa_emails_sent_total{{type="{etype}",status="{status}"}} {val}')

        lines.extend([
            "",
            "# HELP eywa_whatsapp_bridge_unhealthy_logins Number of WhatsApp logins currently in an error or disconnected state.",
            "# TYPE eywa_whatsapp_bridge_unhealthy_logins gauge",
            f"eywa_whatsapp_bridge_unhealthy_logins {len(self.unhealthy_bridge_logins)}",
            "",
            "# HELP eywa_whatsapp_bridge_status_events_total Total bridge status webhook events received from mautrix-whatsapp.",
            "# TYPE eywa_whatsapp_bridge_status_events_total counter",
        ])
        for state_ev, val in sorted(self.bridge_status_events_total.items()):
            lines.append(f'eywa_whatsapp_bridge_status_events_total{{state="{state_ev}"}} {val}')

        if pool is not None:
            try:
                fam_stats = await pool.fetchrow(
                    """
                    SELECT
                        COUNT(*) FILTER (WHERE is_active = TRUE) AS active_families,
                        COUNT(*) FILTER (WHERE is_active = TRUE AND feedback_opt_in = TRUE) AS feedback_opt_in
                    FROM families
                    """
                )
                child_stats = await pool.fetchrow(
                    """
                    SELECT
                        COUNT(*) AS active_children,
                        COUNT(*) FILTER (WHERE c.whatsapp_connected = TRUE) AS wa_connected
                    FROM children c
                    JOIN families f ON c.family_id = f.id
                    WHERE c.is_active = TRUE AND f.is_active = TRUE
                    """
                )
                room_rows = await pool.fetch(
                    """
                    SELECT is_group_chat, is_trusted, COUNT(*) AS cnt
                    FROM family_rooms
                    GROUP BY is_group_chat, is_trusted
                    """
                )
                invite_stats = await pool.fetchrow(
                    """
                    SELECT
                        COUNT(*) FILTER (WHERE used_by_family_id IS NULL) AS open_invites,
                        COUNT(*) FILTER (WHERE used_by_family_id IS NOT NULL) AS used_invites
                    FROM invite_codes
                    """
                )

                active_families = int(fam_stats["active_families"] or 0) if fam_stats else 0
                feedback_opt_in = int(fam_stats["feedback_opt_in"] or 0) if fam_stats else 0
                active_children = int(child_stats["active_children"] or 0) if child_stats else 0
                wa_connected = int(child_stats["wa_connected"] or 0) if child_stats else 0
                open_invites = int(invite_stats["open_invites"] or 0) if invite_stats else 0
                used_invites = int(invite_stats["used_invites"] or 0) if invite_stats else 0

                room_counts = {
                    (True, False): 0,
                    (True, True): 0,
                    (False, False): 0,
                    (False, True): 0,
                }
                for r in room_rows:
                    room_counts[(bool(r["is_group_chat"]), bool(r["is_trusted"]))] = int(r["cnt"])

                lines.extend([
                    "",
                    "# HELP eywa_families_total Number of active parent accounts registered.",
                    "# TYPE eywa_families_total gauge",
                    f"eywa_families_total {active_families}",
                    "",
                    "# HELP eywa_children_total Number of active child accounts registered.",
                    "# TYPE eywa_children_total gauge",
                    f"eywa_children_total {active_children}",
                    "",
                    "# HELP eywa_children_whatsapp_connected_total Number of children with WhatsApp bridge connected.",
                    "# TYPE eywa_children_whatsapp_connected_total gauge",
                    f"eywa_children_whatsapp_connected_total {wa_connected}",
                    "",
                    "# HELP eywa_feedback_opt_in_families_total Number of families opted into feedback emails.",
                    "# TYPE eywa_feedback_opt_in_families_total gauge",
                    f"eywa_feedback_opt_in_families_total {feedback_opt_in}",
                    "",
                    "# HELP eywa_rooms_total Number of known bridged rooms by chat type and trusted state.",
                    "# TYPE eywa_rooms_total gauge",
                    f'eywa_rooms_total{{type="group",trusted="false"}} {room_counts[(True, False)]}',
                    f'eywa_rooms_total{{type="group",trusted="true"}} {room_counts[(True, True)]}',
                    f'eywa_rooms_total{{type="direct",trusted="false"}} {room_counts[(False, False)]}',
                    f'eywa_rooms_total{{type="direct",trusted="true"}} {room_counts[(False, True)]}',
                    "",
                    "# HELP eywa_invites_total Number of beta invite codes by status.",
                    "# TYPE eywa_invites_total gauge",
                    f'eywa_invites_total{{status="open"}} {open_invites}',
                    f'eywa_invites_total{{status="used"}} {used_invites}',
                ])
            except Exception as exc:  # noqa: BLE001
                logger.warning("Fehler beim Abfragen der PostgreSQL-Metriken: %s", exc)

        return "\n".join(lines) + "\n"


metrics = GuardianMetrics()
