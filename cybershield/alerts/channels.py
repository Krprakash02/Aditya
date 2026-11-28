"""Delivery channels. Every channel has an outbox fallback so the system runs (and is fully
auditable) without external gateways; real providers switch on through configuration."""

from __future__ import annotations

import hashlib
import hmac
import json
import smtplib
import time
from dataclasses import dataclass
from email.message import EmailMessage

import httpx

from ..geo import DISTRICTS, INDEX
from ..security import mask_account
from ..timeutil import iso, ist


@dataclass
class Message:
    channel: str
    recipient: str
    address: str
    subject: str
    body: str
    secret: str | None = None


@dataclass
class Result:
    ok: bool
    provider: str
    error: str | None = None


class OutboxProvider:
    """Records the message as delivered-to-outbox. Used in demo / air-gapped mode."""

    def __init__(self, channel: str):
        self.name = f"outbox:{channel}"

    def send(self, msg: Message) -> Result:
        return Result(True, self.name)


class HTTPSMSProvider:
    """Generic JSON SMS gateway (e.g. a state NIC / DLT-registered aggregator)."""

    name = "sms-gateway"

    def __init__(self, url: str, api_key: str, timeout: float = 5.0):
        self.url, self.api_key, self.timeout = url, api_key, timeout

    def send(self, msg: Message) -> Result:
        try:
            r = httpx.post(self.url, json={"to": msg.address, "message": msg.body},
                           headers={"Authorization": f"Bearer {self.api_key}"}, timeout=self.timeout)
            r.raise_for_status()
            return Result(True, self.name)
        except httpx.HTTPError as exc:
            return Result(False, self.name, str(exc)[:300])


class SMTPEmailProvider:
    name = "smtp"

    def __init__(self, host: str, port: int, user: str, password: str, sender: str):
        self.host, self.port, self.user, self.password, self.sender = host, port, user, password, sender

    def send(self, msg: Message) -> Result:
        em = EmailMessage()
        em["From"], em["To"], em["Subject"] = self.sender, msg.address, msg.subject
        em.set_content(msg.body)
        try:
            with smtplib.SMTP(self.host, self.port, timeout=10) as s:
                s.starttls()
                if self.user:
                    s.login(self.user, self.password)
                s.send_message(em)
            return Result(True, self.name)
        except (OSError, smtplib.SMTPException) as exc:
            return Result(False, self.name, str(exc)[:300])


def sign_webhook(secret: str, timestamp: str, body: str) -> str:
    return "sha256=" + hmac.new(secret.encode(), f"{timestamp}.{body}".encode(), hashlib.sha256).hexdigest()


class WebhookProvider:
    """Signed JSON POST for bank / state control-room systems (API trigger)."""

    name = "webhook"

    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout

    def send(self, msg: Message) -> Result:
        ts = str(int(time.time()))
        headers = {"Content-Type": "application/json", "X-CyberShield-Timestamp": ts}
        if msg.secret:
            headers["X-CyberShield-Signature"] = sign_webhook(msg.secret, ts, msg.body)
        try:
            r = httpx.post(msg.address, content=msg.body, headers=headers, timeout=self.timeout)
            r.raise_for_status()
            return Result(True, self.name)
        except httpx.HTTPError as exc:
            return Result(False, self.name, str(exc)[:300])


# ---------------------------------------------------------------------- formatting
def _places(alert: dict, n: int = 2) -> str:
    pred = (alert.get("payload") or {}).get("prediction") or {}
    ds = pred.get("districts") or []
    if ds:
        return ", ".join(f"{d['name']} {d['probability']:.0%}" for d in ds[:n])
    names = [DISTRICTS[INDEX[c]].name for c in alert.get("target_districts_list", []) if c in INDEX]
    return ", ".join(names)


def sms_text(alert: dict) -> str:
    """Short, PII-minimised text (SMS travels over untrusted networks)."""
    acct = mask_account(alert.get("account_no"))
    parts = [f"[I4C {alert['severity']}] {alert['ref']}"]
    if alert["type"] == "WITHDRAWAL_FORECAST":
        pred = alert["payload"]["prediction"]
        win = pred["window"]
        when = "already likely out" if win["status"] == "LIKELY_PASSED" else f"~{win['median_hours_after_fraud']:.0f}h after fraud"
        parts.append(f"likely cash-out {_places(alert)}; a/c {acct} {alert.get('bank_code')}; {when}")
    else:
        parts.append(alert["title"])
    parts.append("Open CyberShield for details.")
    return " ".join(parts)[:320]


def email_text(alert: dict, base_url: str) -> tuple[str, str]:
    subject = f"[{alert['severity']}] {alert['title']} ({alert['ref']})"
    lines = [
        "RESTRICTED - FOR LAW ENFORCEMENT / AUTHORISED FI USE ONLY", "",
        f"Alert:     {alert['ref']} ({alert['type']})",
        f"Severity:  {alert['severity']}",
        f"Raised:    {ist(alert['created_at'])}", "",
        alert["summary"], "",
    ]
    actions = (alert.get("payload") or {}).get("recommended_actions") or {}
    for audience, items in actions.items():
        lines.append(f"Recommended actions ({audience.upper()}):")
        lines += [f"  - {a}" for a in items]
    lines += ["", f"Details and acknowledgement: {base_url}/#/alerts/{alert['id']}"]
    return subject, "\n".join(lines)


def webhook_body(alert: dict) -> str:
    payload = alert.get("payload") or {}
    return json.dumps({
        "event": "alert",
        "alert": {
            "ref": alert["ref"], "type": alert["type"], "severity": alert["severity"], "status": alert["status"],
            "title": alert["title"], "summary": alert["summary"], "account_no": alert.get("account_no"),
            "bank_code": alert.get("bank_code"), "complaint_ids": alert.get("complaint_ids_list", []),
            "target_states": alert.get("target_states_list", []), "target_districts": alert.get("target_districts_list", []),
            "prediction": payload.get("prediction"), "recommended_actions": payload.get("recommended_actions"),
            "created_at": iso(alert["created_at"]),
        },
        "sent_at": iso(time.time()),
    }, sort_keys=True, default=str)
