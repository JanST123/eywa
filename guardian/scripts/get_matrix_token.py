#!/usr/bin/env python3
"""
Hilfsskript zum einmaligen Erzeugen eines Matrix Access-Tokens + einer festen Device-ID
für den Kinder-Observer-Account oder den Guardian-Bot.

Beispiel:
  python3 scripts/get_matrix_token.py \
    --homeserver https://matrix.dein-server.de \
    --username @kind:dein-server.de \
    --device-name "Child Safety Observer"
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import sys
import urllib.error
import urllib.request


def normalize_matrix_user_id(username: str) -> str:
    """Converts 'user@domain' or '@user:domain' to canonical '@user:domain'."""
    u = username.strip()
    if not u.startswith("@") and "@" in u and ":" not in u:
        local, domain = u.split("@", 1)
        return f"@{local}:{domain}"
    return u


async def obtain_token(homeserver: str, username: str, password: str, device_name: str) -> int:
    user_id = normalize_matrix_user_id(username)
    base_url = homeserver.rstrip("/")

    # Try matrix-nio first if installed, otherwise use standard library HTTPS call to /_matrix/client/v3/login
    try:
        from nio import AsyncClient, LoginResponse  # type: ignore

        client = AsyncClient(base_url, user_id)
        try:
            resp = await client.login(password=password, device_name=device_name)
            if isinstance(resp, LoginResponse):
                _print_success(resp.user_id, resp.access_token, resp.device_id, device_name)
                return 0
            print(f"\n❌ Login fehlgeschlagen: {resp}", file=sys.stderr)
            return 1
        finally:
            await client.close()
    except ImportError:
        login_url = f"{base_url}/_matrix/client/v3/login"
        payload = json.dumps(
            {
                "type": "m.login.password",
                "identifier": {"type": "m.id.user", "user": user_id},
                "password": password,
                "initial_device_display_name": device_name,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            login_url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as response:
                data = json.loads(response.read().decode("utf-8"))
                _print_success(
                    data.get("user_id", user_id),
                    data["access_token"],
                    data["device_id"],
                    device_name,
                )
                return 0
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            print(f"\n❌ Login fehlgeschlagen (HTTP {exc.code}): {err_body}", file=sys.stderr)
            return 1
        except Exception as exc:  # noqa: BLE001
            print(f"\n❌ Verbindungsfehler zu {login_url}: {exc}", file=sys.stderr)
            return 1


def _print_success(user_id: str, access_token: str, device_id: str, device_name: str) -> None:
    print("\n✅ Login erfolgreich! Trage folgende Werte in deine config.yaml ein:\n")
    print(f'      user_id: "{user_id}"')
    print(f'      access_token: "{access_token}"')
    print(f'      device_id: "{device_id}"')
    print(f'      device_name: "{device_name}"\n')
    print("⚠️  WICHTIG: Verwende KEINEN Logout für diese Sitzung, sonst wird das Token ungültig.")
    print("🔐 Vergiss nicht, dieses neue Gerät einmalig in Element X / Element Web zu verifizieren,")
    print("   damit Ende-zu-Ende-verschlüsselte WhatsApp-Bridge-Nachrichten entschlüsselt werden können!")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Erzeugt ein Matrix Access-Token + Device-ID für matrix-guardian"
    )
    parser.add_argument(
        "--homeserver",
        required=True,
        help="URL deines Matrix-Homeservers (z.B. https://matrix.jan8.de)",
    )
    parser.add_argument(
        "--username",
        required=True,
        help="Volle Matrix User-ID (z.B. @marie:jan8.de oder marie@jan8.de)",
    )
    parser.add_argument(
        "--password",
        default=None,
        help="Optionales Passwort (falls nicht angegeben, wird interaktiv abgefragt)",
    )
    parser.add_argument(
        "--device-name",
        default="Child Safety Observer",
        help="Anzeigename des Geräts in der Geräteliste",
    )
    args = parser.parse_args()
    user_id = normalize_matrix_user_id(args.username)
    password = args.password if args.password is not None else getpass.getpass(f"Matrix-Passwort für {user_id}: ")
    sys.exit(asyncio.run(obtain_token(args.homeserver, user_id, password, args.device_name)))


if __name__ == "__main__":
    main()
