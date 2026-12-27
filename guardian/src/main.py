"""Main entrypoint for Eywa Matrix Child Guardian (supports both YAML self-host & PostgreSQL multi-tenant)."""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import signal
import sys

from src.config import load_config
from src.guardian import MatrixGuardianService
from src.tenant_loader import MultiTenantGuardianRunner


def setup_logging(level_name: str) -> None:
    level = getattr(logging, level_name.upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def init_sentry() -> None:
    dsn = os.environ.get("SENTRY_DSN", "").strip()
    if not dsn:
        return
    try:
        import sentry_sdk
        from sentry_sdk.integrations.logging import LoggingIntegration

        sentry_sdk.init(
            dsn=dsn,
            environment=os.environ.get("SENTRY_ENVIRONMENT", "production"),
            release="eywa-guardian",
            send_default_pii=False,
            traces_sample_rate=0.0,
            integrations=[
                LoggingIntegration(level=logging.INFO, event_level=logging.ERROR),
            ],
        )
        sentry_sdk.set_tag("service", "eywa-guardian")
        sentry_sdk.set_tag("gemini_model", os.environ.get("GEMINI_MODEL", "unknown"))
        logging.getLogger("matrix_guardian").info("Bugsink/Sentry Error-Reporting aktiviert (eywa-guardian).")
    except Exception as exc:  # noqa: BLE001
        logging.getLogger("matrix_guardian").warning("Sentry-Initialisierung übersprungen: %s", exc)


async def async_main(config_path: str | None) -> int:
    db_url = os.environ.get("GUARDIAN_DB_URL", "").strip()

    if db_url:
        setup_logging(os.environ.get("LOG_LEVEL", "INFO"))
        init_sentry()
        logger = logging.getLogger("matrix_guardian")
        logger.info("Starte Eywa Matrix Child Guardian im Multi-Tenant PostgreSQL-Modus...")
        runner = MultiTenantGuardianRunner(db_url=db_url)
        loop = asyncio.get_running_loop()

        def _handle_signal() -> None:
            logger.info("Stopp-Signal empfangen, fahre Multi-Tenant Guardian herunter...")
            asyncio.create_task(runner.stop())

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, _handle_signal)
            except NotImplementedError:
                pass

        try:
            await runner.start()
        finally:
            await runner.stop()
        return 0

    try:
        config = load_config(config_path)
    except Exception as exc:  # noqa: BLE001
        print(f"[FATAL] Konfigurationsfehler: {exc}", file=sys.stderr)
        return 1

    setup_logging(config.storage.log_level)
    init_sentry()
    logger = logging.getLogger("matrix_guardian")
    logger.info(
        "Starte Matrix Child Guardian (Gemini Modell: %s, Familien: %d)",
        config.gemini.model,
        len(config.families),
    )

    service = MatrixGuardianService(config)
    loop = asyncio.get_running_loop()

    def _handle_signal() -> None:
        logger.info("Stopp-Signal empfangen, fahre Matrix Child Guardian herunter...")
        asyncio.create_task(service.stop())

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _handle_signal)
        except NotImplementedError:
            pass

    try:
        await service.start()
    finally:
        await service.stop()

    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Eywa Matrix Child Guardian Service")
    parser.add_argument(
        "-c",
        "--config",
        default=None,
        help="Pfad zur config.yaml (Standard: config.yaml oder $GUARDIAN_CONFIG; ignoriert wenn $GUARDIAN_DB_URL gesetzt ist)",
    )
    args = parser.parse_args()
    sys.exit(asyncio.run(async_main(args.config)))


if __name__ == "__main__":
    main()
