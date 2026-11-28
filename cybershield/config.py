"""Runtime configuration (12-factor: everything overridable through environment variables)."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
WEB_DIR = BASE_DIR / "web"


def _env(name: str, default):
    raw = os.getenv(f"CYBERSHIELD_{name}")
    if raw is None:
        return default
    if isinstance(default, bool):
        return raw.strip().lower() in {"1", "true", "yes", "on"}
    if isinstance(default, int):
        return int(raw)
    if isinstance(default, float):
        return float(raw)
    if isinstance(default, Path):
        return Path(raw)
    return raw


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: _env("DATA_DIR", BASE_DIR / "var"))
    secret_key: str = field(default_factory=lambda: _env("SECRET_KEY", ""))
    token_ttl_minutes: int = field(default_factory=lambda: _env("TOKEN_TTL_MINUTES", 480))
    demo_password: str = field(default_factory=lambda: _env("DEMO_PASSWORD", "Demo@2026"))
    public_base_url: str = field(default_factory=lambda: _env("PUBLIC_BASE_URL", "http://localhost:8000"))
    tile_url: str = field(default_factory=lambda: _env("TILE_URL", "https://tile.openstreetmap.org/{z}/{x}/{y}.png"))

    # synthetic bootstrap
    synth_days: int = field(default_factory=lambda: _env("SYNTH_DAYS", 180))
    synth_complaints_per_day: float = field(default_factory=lambda: _env("SYNTH_COMPLAINTS_PER_DAY", 160.0))
    synth_syndicates: int = field(default_factory=lambda: _env("SYNTH_SYNDICATES", 40))
    synth_legit_accounts: int = field(default_factory=lambda: _env("SYNTH_LEGIT_ACCOUNTS", 3000))
    synth_seed: int = field(default_factory=lambda: _env("SYNTH_SEED", 2026))
    holdout_days: int = field(default_factory=lambda: _env("HOLDOUT_DAYS", 30))
    seed_alert_hours: float = field(default_factory=lambda: _env("SEED_ALERT_HOURS", 36.0))

    # alerting
    alert_dedup_hours: float = field(default_factory=lambda: _env("ALERT_DEDUP_HOURS", 6.0))
    dispatch_async: bool = field(default_factory=lambda: _env("DISPATCH_ASYNC", True))
    sms_gateway_url: str = field(default_factory=lambda: _env("SMS_GATEWAY_URL", ""))
    sms_gateway_key: str = field(default_factory=lambda: _env("SMS_GATEWAY_KEY", ""))
    smtp_host: str = field(default_factory=lambda: _env("SMTP_HOST", ""))
    smtp_port: int = field(default_factory=lambda: _env("SMTP_PORT", 587))
    smtp_user: str = field(default_factory=lambda: _env("SMTP_USER", ""))
    smtp_password: str = field(default_factory=lambda: _env("SMTP_PASSWORD", ""))
    smtp_sender: str = field(default_factory=lambda: _env("SMTP_SENDER", "alerts@cybershield.local"))
    webhooks_enabled: bool = field(default_factory=lambda: _env("WEBHOOKS_ENABLED", False))

    # live demo stream (synthetic complaints + bank feed)
    demo_stream: bool = field(default_factory=lambda: _env("DEMO_STREAM", False))
    demo_stream_interval_s: float = field(default_factory=lambda: _env("DEMO_STREAM_INTERVAL_S", 20.0))
    demo_time_scale: float = field(default_factory=lambda: _env("DEMO_TIME_SCALE", 1.0 / 60.0))

    max_evidence_mb: int = field(default_factory=lambda: _env("MAX_EVIDENCE_MB", 25))

    def __post_init__(self):
        self.data_dir = Path(self.data_dir)
        if not self.secret_key:
            # Ephemeral key: tokens die on restart. Set CYBERSHIELD_SECRET_KEY in any real deployment.
            self.secret_key = secrets.token_urlsafe(48)
            self.ephemeral_secret = True
        else:
            self.ephemeral_secret = False

    @property
    def db_path(self) -> Path:
        return self.data_dir / "cybershield.db"

    @property
    def artifacts_dir(self) -> Path:
        return self.data_dir / "artifacts"

    @property
    def evidence_dir(self) -> Path:
        return self.data_dir / "evidence"

    @property
    def engine_path(self) -> Path:
        return self.artifacts_dir / "engine.joblib"

    @property
    def world_path(self) -> Path:
        return self.artifacts_dir / "world.joblib"

    def ensure_dirs(self) -> None:
        for p in (self.data_dir, self.artifacts_dir, self.evidence_dir):
            p.mkdir(parents=True, exist_ok=True)
