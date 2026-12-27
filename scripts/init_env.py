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
        raw_env = ENV_LOCAL.read_text(encoding="utf-8")
        env_values: dict[str, str] = {}
        for line in raw_env.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env_values[k.strip()] = v.strip()
        if not env_values.get("MCP_SERVICE_TOKEN") or env_values.get("MCP_SERVICE_TOKEN") == "CHANGE_ME_MCP_SERVICE_TOKEN":
            mcp_token = "mcp-svc-" + secrets.token_hex(24)
            raw_env = raw_env.rstrip() + f"\nMCP_TICKETS_BASE_URL=http://mcp-tickets:8100\nMCP_SERVICE_TOKEN={mcp_token}\n"
            ENV_LOCAL.write_text(raw_env, encoding="utf-8")
            ENV_LOCAL.chmod(0o600)
            env_values["MCP_SERVICE_TOKEN"] = mcp_token
            print("Added generated MCP_SERVICE_TOKEN to existing .env.")
        if not env_values.get("SESSION_SECRET") or env_values.get("SESSION_SECRET") == "CHANGE_ME_SESSION_SECRET":
            sess_sec = secrets.token_hex(32)
            raw_env = raw_env.rstrip() + f"\nSESSION_SECRET={sess_sec}\n"
            ENV_LOCAL.write_text(raw_env, encoding="utf-8")
            ENV_LOCAL.chmod(0o600)
            env_values["SESSION_SECRET"] = sess_sec
        if not env_values.get("GRAFANA_ADMIN_PASSWORD") or env_values.get("GRAFANA_ADMIN_PASSWORD") == "CHANGE_ME_GRAFANA_ADMIN_PASSWORD":
            graf_pass = _gen_password(20)
            raw_env = raw_env.rstrip() + f"\nGRAFANA_HOST_PORT=23000\nGRAFANA_ADMIN_USER=admin\nGRAFANA_ADMIN_PASSWORD={graf_pass}\n"
            ENV_LOCAL.write_text(raw_env, encoding="utf-8")
            ENV_LOCAL.chmod(0o600)
            env_values["GRAFANA_ADMIN_PASSWORD"] = graf_pass
    else:
        pg_pass = _gen_password(20)
        kc_admin_pass = _gen_password(20)
        emp_pass = _gen_password(16)
        emp2_pass = _gen_password(16)
        aud_pass = _gen_password(16)
        adm_pass = _gen_password(16)
        litellm_key = "sk-local-" + secrets.token_hex(16)
        mcp_token = "mcp-svc-" + secrets.token_hex(24)

        replacements = {
            "CHANGE_ME_LOCAL_DB_PASSWORD": pg_pass,
            "CHANGE_ME_KEYCLOAK_ADMIN_PASSWORD": kc_admin_pass,
            "CHANGE_ME_EMPLOYEE_PASSWORD": emp_pass,
            "CHANGE_ME_AUDITOR_PASSWORD": aud_pass,
            "CHANGE_ME_ADMIN_PASSWORD": adm_pass,
            "CHANGE_ME_LITELLM_INTERNAL_KEY": litellm_key,
            "CHANGE_ME_MCP_SERVICE_TOKEN": mcp_token,
            "CHANGE_ME_SESSION_SECRET": secrets.token_hex(32),
            "CHANGE_ME_GRAFANA_ADMIN_PASSWORD": _gen_password(20),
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
    REALM_OUTPUT.chmod(0o644)
    print("Rendered local config/keycloak/realm-ai-gateway.json (gitignored).")


if __name__ == "__main__":
    main()
