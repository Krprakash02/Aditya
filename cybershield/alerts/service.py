"""Alert lifecycle: de-duplication, persistence, jurisdiction routing and multi-channel delivery."""

from __future__ import annotations

import asyncio
import itertools
import json
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from ..config import Settings
from ..security import (BANK_OFFICER, DISTRICT_OFFICER, I4C_ADMIN, STATE_OFFICER, Principal, alert_visible)
from ..storage import Database, pipe, unpipe
from ..taxonomy import SEVERITY_RANK
from .channels import (HTTPSMSProvider, Message, OutboxProvider, SMTPEmailProvider, WebhookProvider, email_text,
                       sms_text, webhook_body)
from .rules import AlertDraft

log = logging.getLogger("cybershield.alerts")

USER_CHANNELS = {"CRITICAL": ("sms", "email"), "HIGH": ("sms", "email"), "MEDIUM": ("email",), "LOW": ()}


class Broker:
    """In-process pub/sub feeding the dashboards' Server-Sent-Event streams."""

    def __init__(self):
        self._subs: dict[int, tuple[asyncio.Queue, Principal, asyncio.AbstractEventLoop]] = {}
        self._ids = itertools.count(1)
        self._lock = threading.Lock()

    def subscribe(self, principal: Principal, loop: asyncio.AbstractEventLoop) -> tuple[int, asyncio.Queue]:
        q: asyncio.Queue = asyncio.Queue(maxsize=500)
        with self._lock:
            sid = next(self._ids)
            self._subs[sid] = (q, principal, loop)
        return sid, q

    def unsubscribe(self, sid: int) -> None:
        with self._lock:
            self._subs.pop(sid, None)

    def publish(self, event: dict, alert: dict | None = None) -> int:
        with self._lock:
            subs = list(self._subs.values())
        sent = 0
        for q, p, loop in subs:
            if alert is not None and not alert_visible(p, alert):
                continue
            try:
                loop.call_soon_threadsafe(_offer, q, event)
                sent += 1
            except RuntimeError:  # loop closed
                pass
        return sent

    @property
    def subscribers(self) -> int:
        return len(self._subs)


def _offer(q: asyncio.Queue, event: dict) -> None:
    if q.full():
        try:
            q.get_nowait()
        except asyncio.QueueEmpty:
            pass
    q.put_nowait(event)


def parse_alert(row: dict | None) -> dict | None:
    if row is None:
        return None
    a = dict(row)
    a["payload"] = json.loads(a["payload"]) if a.get("payload") else {}
    a["outcome"] = json.loads(a["outcome"]) if a.get("outcome") else None
    a["complaint_ids_list"] = unpipe(a.get("complaint_ids"))
    a["target_states_list"] = unpipe(a.get("target_states"))
    a["target_districts_list"] = unpipe(a.get("target_districts"))
    return a


class AlertService:
    def __init__(self, db: Database, settings: Settings, broker: Broker):
        self.db, self.settings, self.broker = db, settings, broker
        self.providers = {
            "sms": HTTPSMSProvider(settings.sms_gateway_url, settings.sms_gateway_key) if settings.sms_gateway_url else OutboxProvider("sms"),
            "email": (SMTPEmailProvider(settings.smtp_host, settings.smtp_port, settings.smtp_user, settings.smtp_password,
                                        settings.smtp_sender) if settings.smtp_host else OutboxProvider("email")),
            "webhook": WebhookProvider() if settings.webhooks_enabled else OutboxProvider("webhook"),
        }
        self._pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="alert-dispatch") if settings.dispatch_async else None
        self._lock = threading.RLock()

    def shutdown(self) -> None:
        if self._pool:
            self._pool.shutdown(wait=True)

    # ------------------------------------------------------------------ lifecycle
    def get(self, alert_id: int) -> dict | None:
        return parse_alert(self.db.one("SELECT * FROM alerts WHERE id=?", (alert_id,)))

    def raise_alert(self, d: AlertDraft, deliver: bool = True) -> tuple[dict, bool]:
        """Persist (or merge into a recent duplicate) and dispatch. Returns (alert, created)."""
        with self._lock:
            existing = None
            if d.dedup_key:
                existing = self.db.one(
                    "SELECT * FROM alerts WHERE dedup_key=? AND created_at>=? AND status IN ('NEW','ACKNOWLEDGED','IN_PROGRESS') "
                    "ORDER BY id DESC LIMIT 1", (d.dedup_key, d.created_at - self.settings.alert_dedup_hours * 3600))
            if existing:
                return self._merge(parse_alert(existing), d, deliver), False
            now = d.created_at
            aid = self.db.insert("alerts", {
                "ref": None, "type": d.type, "severity": d.severity, "status": "NEW", "title": d.title,
                "summary": d.summary, "payload": json.dumps(d.payload, default=str), "complaint_ids": pipe(d.complaint_ids),
                "account_no": d.account_no, "bank_code": d.bank_code, "target_states": pipe(d.target_states),
                "target_districts": pipe(d.target_districts), "dedup_key": d.dedup_key, "created_at": now, "updated_at": now,
            })
            ref = f"AL-{datetime.fromtimestamp(now, timezone.utc):%Y%m%d}-{aid:06d}"
            self.db.execute("UPDATE alerts SET ref=? WHERE id=?", (ref, aid))
        alert = self.get(aid)
        if deliver:
            self._dispatch(alert)
        self.broker.publish({"event": "alert.created", "alert": self.card(alert)}, alert)
        return alert, True

    def _merge(self, old: dict, d: AlertDraft, deliver: bool) -> dict:
        ids = list(dict.fromkeys(old["complaint_ids_list"] + d.complaint_ids))
        escalated = SEVERITY_RANK[d.severity] > SEVERITY_RANK[old["severity"]]
        severity = d.severity if escalated else old["severity"]
        payload = old["payload"]
        payload.setdefault("linked_complaints", [])
        for c in d.complaint_ids:
            if c not in payload["linked_complaints"]:
                payload["linked_complaints"].append(c)
        if d.type == "WITHDRAWAL_FORECAST":
            payload["prediction"] = d.payload.get("prediction", payload.get("prediction"))
            base = payload.get("combined_amount", float(payload.get("complaint", {}).get("amount") or 0))
            payload["combined_amount"] = base + float(d.payload["complaint"]["amount"] or 0)
        self.db.execute("UPDATE alerts SET complaint_ids=?, severity=?, payload=?, updated_at=? WHERE id=?",
                        (pipe(ids), severity, json.dumps(payload, default=str), d.created_at, old["id"]))
        self.db.insert("alert_actions", {"alert_id": old["id"], "username": "system", "action": "MERGED",
                                         "note": f"Linked {', '.join(d.complaint_ids)}" + (" (escalated)" if escalated else ""),
                                         "created_at": d.created_at})
        alert = self.get(old["id"])
        if deliver and escalated:
            self._dispatch(alert)
        self.broker.publish({"event": "alert.updated", "alert": self.card(alert)}, alert)
        return alert

    def set_status(self, alert_id: int, p: Principal, status: str, note: str = "", assigned_to: str | None = None) -> dict:
        now = time.time()
        fields, params = ["status=?", "updated_at=?"], [status, now]
        if status == "ACKNOWLEDGED":
            fields += ["acknowledged_by=?", "acknowledged_at=?"]
            params += [p.username, now]
        if assigned_to is not None:
            fields.append("assigned_to=?")
            params.append(assigned_to)
        self.db.execute(f"UPDATE alerts SET {', '.join(fields)} WHERE id=?", (*params, alert_id))
        self.db.insert("alert_actions", {"alert_id": alert_id, "username": p.username, "action": status, "note": note,
                                         "created_at": now})
        alert = self.get(alert_id)
        self.broker.publish({"event": "alert.updated", "alert": self.card(alert)}, alert)
        return alert

    def record_outcome(self, alert: dict, w: dict) -> dict:
        """Close the loop: compare a bank-reported cash-out with what the alert predicted."""
        outcome = alert.get("outcome") or {"observed": []}
        if any(o["withdrawal_id"] == w["withdrawal_id"] for o in outcome["observed"]):
            return alert
        pred = (alert.get("payload") or {}).get("prediction") or {}
        ranks = {d["code"]: d["rank"] for d in pred.get("districts", [])}
        pts = {p["point_id"] for d in pred.get("districts", [])[:3] for p in d.get("cash_points", [])}
        rank = ranks.get(w["district"])
        outcome["observed"].append({
            "withdrawal_id": w["withdrawal_id"], "district": w["district"], "point_id": w.get("point_id"),
            "amount": w.get("amount"), "withdrawal_time": w["withdrawal_time"], "predicted_rank": rank,
            "point_predicted": w.get("point_id") in pts,
            "before_alert": float(w["withdrawal_time"]) < float(alert["created_at"]),
        })
        first = outcome["observed"][0]
        outcome["top1_hit"] = first["predicted_rank"] == 1
        outcome["top3_hit"] = first["predicted_rank"] is not None and first["predicted_rank"] <= 3
        self.db.execute("UPDATE alerts SET outcome=?, updated_at=? WHERE id=?",
                        (json.dumps(outcome, default=str), time.time(), alert["id"]))
        label = f"rank {rank}" if rank else "outside predicted list"
        self.db.insert("alert_actions", {"alert_id": alert["id"], "username": "bank-feed", "action": "CASH_OUT_OBSERVED",
                                         "note": f"{w['district']} {w.get('point_id') or ''} ({label})", "created_at": time.time()})
        alert = self.get(alert["id"])
        self.broker.publish({"event": "alert.outcome", "alert": self.card(alert)}, alert)
        return alert

    # ------------------------------------------------------------------ routing & delivery
    def route(self, alert: dict) -> list[Message]:
        sev, typ = alert["severity"], alert["type"]
        states, districts = set(alert["target_states_list"]), set(alert["target_districts_list"])
        msgs: list[Message] = []
        sms = sms_text(alert)
        subject, body = email_text(alert, self.settings.public_base_url)
        for u in self.db.all("SELECT * FROM users WHERE active=1"):
            role, chans = u["role"], USER_CHANNELS[sev]
            if role == I4C_ADMIN:
                chans = chans if sev == "CRITICAL" else (("email",) if typ == "SURGE" else ())
            elif role == STATE_OFFICER:
                if u["state_code"] not in states:
                    continue
                chans = chans if sev == "CRITICAL" else (("email",) if sev == "HIGH" else ())
            elif role == DISTRICT_OFFICER:
                if u["district_code"] not in districts:
                    continue
            elif role == BANK_OFFICER:
                if u["bank_code"] != alert.get("bank_code") or typ not in ("WITHDRAWAL_FORECAST", "MULE_NETWORK"):
                    continue
            else:
                continue
            for ch in chans:
                addr = u["phone"] if ch == "sms" else u["email"]
                if addr:
                    msgs.append(Message(ch, u["username"], addr, subject if ch == "email" else "", sms if ch == "sms" else body))
        hook_body = None
        for e in self.db.all("SELECT * FROM org_endpoints WHERE active=1 AND channel='webhook'"):
            if SEVERITY_RANK[sev] < SEVERITY_RANK.get(e["min_severity"] or "MEDIUM", 1):
                continue
            match = ((e["org_type"] == "bank" and e["org_code"] == alert.get("bank_code")
                      and typ in ("WITHDRAWAL_FORECAST", "MULE_NETWORK"))
                     or (e["org_type"] == "state" and e["org_code"] in states)
                     or (e["org_type"] == "district" and e["org_code"] in districts)
                     or e["org_type"] == "i4c")
            if match:
                hook_body = hook_body or webhook_body(alert)
                msgs.append(Message("webhook", f"{e['org_type']}:{e['org_code']}", e["target"], "", hook_body, e["secret"]))
        return msgs

    def _dispatch(self, alert: dict) -> None:
        now = time.time()
        for m in self.route(alert):
            did = self.db.insert("deliveries", {
                "alert_id": alert["id"], "channel": m.channel, "recipient": m.recipient, "address": m.address,
                "status": "QUEUED", "attempts": 0, "provider": None, "subject": m.subject, "body": m.body, "created_at": now,
            })
            if self._pool:
                self._pool.submit(self._deliver, did, m)
            else:
                self._deliver(did, m)

    def _deliver(self, delivery_id: int, m: Message, max_attempts: int = 3) -> None:
        provider = self.providers[m.channel]
        result = None
        for attempt in range(1, max_attempts + 1):
            result = provider.send(m)
            if result.ok:
                break
            time.sleep(min(2 ** attempt, 8) if self._pool else 0)
        status = "SENT" if result.ok and not provider.name.startswith("outbox") else ("OUTBOX" if result.ok else "FAILED")
        self.db.execute("UPDATE deliveries SET status=?, attempts=?, provider=?, error=?, sent_at=? WHERE id=?",
                        (status, attempt, result.provider, result.error, time.time() if result.ok else None, delivery_id))
        if not result.ok:
            log.warning("delivery %s via %s failed: %s", delivery_id, m.channel, result.error)

    # ------------------------------------------------------------------ views
    @staticmethod
    def card(a: dict) -> dict:
        pred = (a.get("payload") or {}).get("prediction") or {}
        top = (pred.get("districts") or [None])[0]
        return {
            "id": a["id"], "ref": a["ref"], "type": a["type"], "severity": a["severity"], "status": a["status"],
            "title": a["title"], "summary": a["summary"], "created_at": a["created_at"], "updated_at": a["updated_at"],
            "bank_code": a.get("bank_code"), "target_states": a["target_states_list"],
            "target_districts": a["target_districts_list"], "complaints": len(a["complaint_ids_list"]),
            "top_district": top and {"code": top["code"], "name": top["name"], "lat": top["lat"], "lon": top["lon"],
                                     "probability": top["probability"]},
            "window_status": (pred.get("window") or {}).get("status"),
            "outcome": a.get("outcome") and {k: a["outcome"].get(k) for k in ("top1_hit", "top3_hit")},
        }
