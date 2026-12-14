"""Runtime configuration, read from environment variables (see .env.example)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env_bool(name: str, default: bool) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _load_dotenv(path: Path) -> None:
    """Minimal .env loader: KEY=VALUE lines; existing environment wins."""
    if not path.is_file():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


@dataclass
class Settings:
    data_dir: Path
    allowed_hosts: list[str] = field(default_factory=lambda: ["127.0.0.1", "localhost"])
    min_passphrase_length: int = 12
    kdf_strength: str = "moderate"  # moderate | sensitive | interactive | min (tests only)
    max_output_bytes: int = 1_048_576
    max_timeout: int = 300
    default_token_ttl_minutes: int = 480
    max_token_ttl_minutes: int = 10_080
    admin_session_idle_minutes: int = 30
    ssh_session_idle_seconds: int = 300
    max_sessions: int = 20  # open device sessions across all tokens
    transcript_bytes: int = 262_144  # in-memory transcript kept per session
    verify_tls: bool = False  # most management interfaces use self-signed certificates
    govc_path: str | None = None  # VMware govc binary; default: govc on PATH

    @property
    def db_path(self) -> Path:
        return self.data_dir / "gateway.db"

    @classmethod
    def from_env(cls) -> "Settings":
        _load_dotenv(Path(os.environ.get("GATEWAY_ENV_FILE", ".env")))
        data_dir = Path(
            os.environ.get("GATEWAY_DATA_DIR", Path.home() / ".local/share/credential-gateway")
        ).expanduser()
        hosts = os.environ.get("GATEWAY_ALLOWED_HOSTS", "127.0.0.1,localhost")
        return cls(
            data_dir=data_dir,
            allowed_hosts=[h.strip() for h in hosts.split(",") if h.strip()],
            min_passphrase_length=int(os.environ.get("GATEWAY_MIN_PASSPHRASE_LENGTH", 12)),
            kdf_strength=os.environ.get("GATEWAY_KDF_STRENGTH", "moderate"),
            max_output_bytes=int(os.environ.get("GATEWAY_MAX_OUTPUT_BYTES", 1_048_576)),
            max_timeout=int(os.environ.get("GATEWAY_MAX_TIMEOUT", 300)),
            default_token_ttl_minutes=int(os.environ.get("GATEWAY_DEFAULT_TOKEN_TTL_MINUTES", 480)),
            max_token_ttl_minutes=int(os.environ.get("GATEWAY_MAX_TOKEN_TTL_MINUTES", 10_080)),
            admin_session_idle_minutes=int(os.environ.get("GATEWAY_ADMIN_IDLE_MINUTES", 30)),
            ssh_session_idle_seconds=int(os.environ.get("GATEWAY_SSH_SESSION_IDLE_SECONDS", 300)),
            max_sessions=int(os.environ.get("GATEWAY_MAX_SESSIONS", 20)),
            transcript_bytes=int(os.environ.get("GATEWAY_TRANSCRIPT_BYTES", 262_144)),
            verify_tls=_env_bool("GATEWAY_VERIFY_TLS", False),
            govc_path=os.environ.get("GATEWAY_GOVC_PATH") or None,
        )
