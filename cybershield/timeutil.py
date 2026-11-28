"""Time helpers. Internally every timestamp is a float of UTC epoch seconds."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

HOUR = 3600.0
DAY = 86400.0


def now_ts() -> float:
    return datetime.now(timezone.utc).timestamp()


def iso(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(float(ts), timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


IST = timezone(timedelta(hours=5, minutes=30))


def ist(ts: float | None) -> str:
    """Human-readable Indian Standard Time for alert text (SMS / e-mail are read in IST)."""
    if ts is None:
        return "-"
    return datetime.fromtimestamp(float(ts), IST).strftime("%d %b %H:%M IST")


def parse_ts(value) -> float:
    """Accept epoch seconds or an ISO-8601 string (``Z`` or offset suffix)."""
    if value is None:
        raise ValueError("timestamp is required")
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def day_index(ts: float) -> int:
    return int(ts // DAY)
