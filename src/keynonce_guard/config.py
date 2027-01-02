from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .auth import validate_token


@dataclass(frozen=True)
class Settings:
    db_path: Path
    ai_enabled: bool
    ai_base_url: str
    ai_api_key: str
    ai_model: str
    ai_timeout_seconds: float
    max_upload_bytes: int = 64 * 1024 * 1024
    max_unpacked_bytes: int = 256 * 1024 * 1024
    max_python_files: int = 5000
    max_ast_nodes: int = 3_000_000  # about a minute of analysis
    max_capture_bytes: int = 256 * 1024 * 1024
    max_capture_files: int = 200
    max_capture_packets: int = 1_000_000
    max_flow_bytes: int = 8 * 1024 * 1024
    scope_file: Path | None = None
    offline: bool = False
    api_token: str | None = None

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            db_path=Path(os.getenv("KEYNONCE_DB_PATH", "data/keynonce_guard.db")),
            ai_enabled=os.getenv("AI_ENABLED", "false").lower() == "true",
            ai_base_url=os.getenv("AI_BASE_URL", "https://api.openai.com/v1").rstrip("/"),
            ai_api_key=os.getenv("AI_API_KEY", ""),
            ai_model=os.getenv("AI_MODEL", ""),
            ai_timeout_seconds=float(os.getenv("AI_TIMEOUT_SECONDS", "20")),
            scope_file=Path(os.environ["KNG_SCOPE_FILE"]) if os.getenv("KNG_SCOPE_FILE") else None,
            max_python_files=int(os.getenv("KNG_MAX_SOURCE_FILES", "5000")),
            max_ast_nodes=int(os.getenv("KNG_MAX_AST_NODES", "3000000")),
            max_capture_bytes=int(os.getenv("KNG_MAX_CAPTURE_MB", "256")) * 1024 * 1024,
            offline=os.getenv("KNG_OFFLINE", "false").lower() in ("1", "true", "yes"),
            api_token=validate_token(os.getenv("KNG_API_TOKEN")),
        )
