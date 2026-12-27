#!/usr/bin/env python3
"""Generate local .env and rendered Keycloak realm JSON with random passwords.

Never commits secrets to Git: both .env and config/keycloak/realm-ai-gateway.json
are listed in .gitignore.
"""

from __future__ import annotations

import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENV_EXAMPLE = ROOT / ".env.example"
ENV_LOCAL = ROOT / ".env"
REALM_TEMPLATE = ROOT / "config" / "keycloak" / "realm-ai-gateway.template.json"
REALM_OUTPUT = ROOT / "config" / "keycloak" / "realm-ai-gateway.json"


def _gen_password(length: int = 24) -> str:
    return secrets.token_urlsafe(length)


def main() -> None:
    if ENV_LOCAL.exists():
        print(".env already exists; reading existing local passwords.")
        env_values: dict[str, str] = {}
        for line in ENV_LOCAL.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env_values[k.strip()] = v.strip()
    else:
        pg_pass = _gen_password(20)
        kc_admin_pass = _gen_password(20)
        emp_pass = _gen_password(16)
        emp2_pass = _gen_password(16)
        aud_pass = _gen_password(16)
        adm_pass = _gen_password(16)
        litellm_key = "sk-local-" + secrets.token_hex(16)

        replacements = {
            "CHANGE_ME_LOCAL_DB_PASSWORD": pg_pass,
            "CHANGE_ME_KEYCLOAK_ADMIN_PASSWORD": kc_admin_pass,
            "CHANGE_ME_EMPLOYEE_PASSWORD": emp_pass,
            "CHANGE_ME_AUDITOR_PASSWORD": aud_pass,
            "CHANGE_ME_ADMIN_PASSWORD": adm_pass,
            "CHANGE_ME_LITELLM_INTERNAL_KEY": litellm_key,
        }
        content = ENV_EXAMPLE.read_text(encoding="utf-8")
        for placeholder, value in replacements.items():
            content = content.replace(placeholder, value)
        content += f"\nDEMO_EMPLOYEE_2_PASSWORD={emp2_pass}\n"
        ENV_LOCAL.write_text(content, encoding="utf-8")
        ENV_LOCAL.chmod(0o600)
        print("Created local .env with generated credentials (mode 0600).")
        env_values = {
            "DEMO_EMPLOYEE_PASSWORD": emp_pass,
            "DEMO_EMPLOYEE_2_PASSWORD": emp2_pass,
            "DEMO_AUDITOR_PASSWORD": aud_pass,
            "DEMO_ADMIN_PASSWORD": adm_pass,
        }

    realm_text = REALM_TEMPLATE.read_text(encoding="utf-8")
    realm_replacements = {
        "__DEMO_EMPLOYEE_PASSWORD__": env_values.get("DEMO_EMPLOYEE_PASSWORD", _gen_password(16)),
        "__DEMO_EMPLOYEE_2_PASSWORD__": env_values.get("DEMO_EMPLOYEE_2_PASSWORD", _gen_password(16)),
        "__DEMO_AUDITOR_PASSWORD__": env_values.get("DEMO_AUDITOR_PASSWORD", _gen_password(16)),
        "__DEMO_ADMIN_PASSWORD__": env_values.get("DEMO_ADMIN_PASSWORD", _gen_password(16)),
    }
    for placeholder, value in realm_replacements.items():
        realm_text = realm_text.replace(placeholder, value)
    REALM_OUTPUT.write_text(realm_text, encoding="utf-8")
    REALM_OUTPUT.chmod(0o600)
    print("Rendered local config/keycloak/realm-ai-gateway.json (gitignored).")


if __name__ == "__main__":
    main()
