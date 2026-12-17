"""허브 ↔ 보안 진단(8200) 공유 비밀. 같은 PC의 다른 사이트·프로그램이 8200 을 직접 조작하지 못하게 한다."""
from __future__ import annotations

import hmac
import os
import secrets
from pathlib import Path

KEY_FILE = Path(os.getenv("SECURITY_HUB_KEY_FILE", Path.home() / ".config" / "vibe_ops" / "security-hub.key"))
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}


def hub_key() -> str:
    env = os.getenv("SECURITY_HUB_KEY", "")
    if env:
        return env
    if not KEY_FILE.is_file():
        KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
        KEY_FILE.write_text(secrets.token_urlsafe(32), encoding="utf-8")
    return KEY_FILE.read_text(encoding="utf-8").strip()


def host_ok(host: str) -> bool:
    name = host.strip().lower()
    name = name[1:name.find("]")] if name.startswith("[") else (name.rsplit(":", 1)[0] if name.count(":") == 1 else name)
    extra = {x.strip() for x in os.getenv("SECURITY_ALLOWED_HOSTS", "").split(",") if x.strip()}
    return name in ALLOWED_HOSTS | extra


def key_ok(given: str | None) -> bool:
    return bool(given) and hmac.compare_digest(given.encode(), hub_key().encode())
