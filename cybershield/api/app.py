"""FastAPI application: secure API for LEAs, banks/FIs, I4C and machine integrations."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlparse

import jwt
import pandas as pd
from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .. import __version__, reports
from ..alerts.service import AlertService, Broker, parse_alert
from ..bootstrap import bootstrap
from ..cases import CASE_STATUSES, CaseService
from ..config import WEB_DIR, Settings
from ..engine.service import Engine
from ..geo import DISTRICTS, INDEX, STATES, district_dict
from ..intel import IntelligenceService, ValidationError
from ..security import (BANK_OFFICER, DISTRICT_OFFICER, I4C_ADMIN, INGEST_SERVICE, LEA_ROLES, ROLES, STATE_OFFICER,
                        AuditLog, LoginThrottle, Principal, alert_scope, alert_visible, create_token, decode_token,
                        hash_api_key, mask_account, verify_password)
from ..storage import Database
from ..taxonomy import (ALERT_STATUSES, ALERT_TYPES, BANKS, CASH_POINT_KINDS, CATEGORIES, PAYMENT_MODES, SEVERITIES,
                        SEVERITY_RANK)

log = logging.getLogger("cybershield")
IST_OFFSET_H = 5.5


@dataclass
class AppState:
    settings: Settings
    db: Database
    engine: Engine
    broker: Broker
    alerts: AlertService
    intel: IntelligenceService
    cases: CaseService
    audit: AuditLog
    throttle: LoginThrottle
    started_at: float
    last_scan: float = 0.0


def build_state(settings: Settings, auto_bootstrap: bool = True) -> AppState:
    settings.ensure_dirs()
    if auto_bootstrap and not (settings.engine_path.exists() and settings.db_path.exists()):
        log.warning("No trained engine found - running first-time bootstrap (synthetic demo data)...")
        bootstrap(settings, log=log.warning)
    db = Database(settings.db_path)
    points = pd.DataFrame(db.all("SELECT * FROM cash_points"))
    engine = Engine.load(settings.engine_path, points)
    world = None
    if settings.world_path.exists():
        import joblib
        world = joblib.load(settings.world_path)
    broker = Broker()
    alerts = AlertService(db, settings, broker)
    intel = IntelligenceService(settings, db, engine, alerts, world)
    info = intel.rebuild_live_state()
    log.info("live state rebuilt: %s", info)
    return AppState(settings, db, engine, broker, alerts, intel, CaseService(db, settings), AuditLog(db), LoginThrottle(),
                    time.time())


# ---------------------------------------------------------------------- request models
class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class ComplaintIn(BaseModel):
    complaint_id: str | None = Field(default=None, max_length=64)
    fraud_time: float | str | None = None
    complaint_time: float | str | None = None
    victim_district: str
    category: str
    amount: float
    payment_mode: str | None = None
    beneficiary_account: str = Field(min_length=4, max_length=34)
    beneficiary_bank: str | None = Field(default=None, max_length=16)
    beneficiary_branch_district: str | None = None
    suspect_phone: str | None = Field(default=None, max_length=64)
    beneficiary_devices: list[str] = Field(default_factory=list, max_length=20)
    beneficiary_phones: list[str] = Field(default_factory=list, max_length=20)


class WithdrawalIn(BaseModel):
    withdrawal_id: str | None = Field(default=None, max_length=64)
    complaint_id: str | None = None
    account_no: str | None = None
    point_id: str | None = None
    lat: float | None = Field(default=None, ge=-90, le=90)
    lon: float | None = Field(default=None, ge=-180, le=180)
    district: str | None = None
    channel: str | None = None
    amount: float = 0.0
    withdrawal_time: float | str | None = None


class StatusIn(BaseModel):
    status: str
    note: str = Field(default="", max_length=2000)
    assigned_to: str | None = None


class CaseIn(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    alert_id: int | None = None


class NoteIn(BaseModel):
    body: str = Field(min_length=1, max_length=10000)


class CaseStatusIn(BaseModel):
    status: str
    assigned_to: str | None = None


class SimulateIn(BaseModel):
    n: int = Field(default=5, ge=1, le=200)


class ScanIn(BaseModel):
    kind: Literal["hotspot", "mule", "all"] = "all"


class ToggleIn(BaseModel):
    enabled: bool


# ---------------------------------------------------------------------- app factory
def create_app(settings: Settings | None = None, auto_bootstrap: bool = True, background: bool = True) -> FastAPI:
    settings = settings or Settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        state = await run_in_threadpool(build_state, settings, auto_bootstrap)
        app.state.cs = state
        task = asyncio.create_task(_background_loop(state)) if background else None
        try:
            yield
        finally:
            if task:
                task.cancel()
            state.alerts.shutdown()
            state.db.close()

    app = FastAPI(title="CyberShield - Predictive Withdrawal Intelligence", version=__version__, lifespan=lifespan,
                  docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json")
    tile_host = urlparse(settings.tile_url.replace("{s}", "a")).netloc
    tile_src = f"https://{tile_host}" if tile_host else ""
    if tile_host.count(".") >= 2:
        tile_src += " https://*." + ".".join(tile_host.split(".")[-2:])
    csp = (f"default-src 'self'; img-src 'self' data: blob: {tile_src}; style-src 'self' 'unsafe-inline'; script-src 'self'; "
           "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
        resp.headers.setdefault("Content-Security-Policy", csp)
        if request.url.path.startswith("/api/"):
            resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    @app.exception_handler(ValidationError)
    async def _validation(_: Request, exc: ValidationError):
        return JSONResponse({"detail": str(exc)}, status_code=422)

    @app.exception_handler(PermissionError)
    async def _perm(_: Request, exc: PermissionError):
        return JSONResponse({"detail": str(exc)}, status_code=403)

    # ------------------------------------------------------------------ dependencies
    def st(request: Request) -> AppState:
        return request.app.state.cs

    def principal(request: Request, authorization: str | None = Header(default=None),
                  x_api_key: str | None = Header(default=None)) -> Principal:
        s = st(request)
        if x_api_key:
            row = s.db.one("SELECT * FROM api_keys WHERE key_hash=? AND active=1", (hash_api_key(x_api_key),))
            if not row:
                raise HTTPException(401, "invalid API key")
            return Principal(f"apikey:{row['name']}", row["role"], row["name"], row["state_code"], None, row["bank_code"], via="api_key")
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(401, "authentication required", headers={"WWW-Authenticate": "Bearer"})
        try:
            p = decode_token(authorization[7:], s.settings.secret_key)
        except jwt.PyJWTError:
            raise HTTPException(401, "invalid or expired token", headers={"WWW-Authenticate": "Bearer"}) from None
        if not s.db.scalar("SELECT active FROM users WHERE username=?", (p.username,)):
            raise HTTPException(401, "account disabled")
        return p

    def require(*roles: str):
        def dep(p: Principal = Depends(principal)) -> Principal:
            if p.role not in roles:
                raise HTTPException(403, f"role {p.role} may not perform this action")
            return p
        return dep

    any_user = require(I4C_ADMIN, STATE_OFFICER, DISTRICT_OFFICER, BANK_OFFICER)
    lea = require(*LEA_ROLES)
    admin = require(I4C_ADMIN)

    def ip(request: Request) -> str | None:
        return request.client.host if request.client else None

    # ------------------------------------------------------------------ public
    @app.get("/healthz")
    def healthz(request: Request):
        s = st(request)
        return {"status": "ok", "version": __version__, "uptime_s": round(time.time() - s.started_at), **s.engine.stats()}

    @app.get("/api/meta")
    def meta(request: Request):
        s = st(request)
        return {
            "districts": [district_dict(i) for i in range(len(DISTRICTS))],
            "states": [{"code": k, "name": v} for k, v in sorted(STATES.items(), key=lambda kv: kv[1])],
            "categories": [{"code": c.code, "label": c.label} for c in CATEGORIES.values()],
            "payment_modes": PAYMENT_MODES, "banks": [{"code": c, "name": n} for c, n in BANKS],
            "severities": SEVERITIES, "alert_types": ALERT_TYPES, "alert_statuses": ALERT_STATUSES,
            "case_statuses": CASE_STATUSES, "cash_point_kinds": CASH_POINT_KINDS, "roles": ROLES,
            "tile_url": s.settings.tile_url, "demo_mode": s.intel.world is not None,
        }

    # ------------------------------------------------------------------ auth
    @app.post("/api/auth/login")
    def login(body: LoginIn, request: Request):
        s = st(request)
        if s.throttle.blocked(body.username):
            s.audit.record(None, "LOGIN_BLOCKED", body.username, ip=ip(request))
            raise HTTPException(429, "too many failed attempts - try again later")
        u = s.db.one("SELECT * FROM users WHERE username=? AND active=1", (body.username,))
        if not u or not verify_password(body.password, u["password_hash"]):
            s.throttle.fail(body.username)
            s.audit.record(None, "LOGIN_FAILED", body.username, ip=ip(request))
            raise HTTPException(401, "invalid credentials")
        s.throttle.reset(body.username)
        p = Principal(u["username"], u["role"], u["full_name"], u["state_code"], u["district_code"], u["bank_code"])
        s.audit.record(p, "LOGIN", p.username, ip=ip(request))
        return {"access_token": create_token(p, s.settings.secret_key, s.settings.token_ttl_minutes), "token_type": "bearer",
                "expires_in": s.settings.token_ttl_minutes * 60, "user": p.public()}

    @app.get("/api/auth/me")
    def me(p: Principal = Depends(principal)):
        return p.public()

    @app.post("/api/auth/stream-token")
    def stream_token(request: Request, p: Principal = Depends(any_user)):
        """Short-lived token for EventSource (which cannot send headers) so the session JWT never lands in URLs."""
        return {"token": create_token(p, st(request).settings.secret_key, 5, purpose="stream")}

    # ------------------------------------------------------------------ ingestion (NCRP / banks)
    @app.post("/api/v1/complaints", status_code=201)
    def ingest_complaint(body: ComplaintIn, request: Request, p: Principal = Depends(require(INGEST_SERVICE, I4C_ADMIN))):
        s = st(request)
        out = s.intel.ingest_complaint(body.model_dump(), source="api" if p.via == "api_key" else "manual")
        s.audit.record(p, "INGEST_COMPLAINT", out["complaint"]["complaint_id"], {"alert": out["alert"]["ref"]}, ip(request))
        return out

    @app.post("/api/v1/predict")
    def predict(body: ComplaintIn, request: Request, p: Principal = Depends(any_user)):
        """What-if prediction: nothing is stored and no alert is raised."""
        s = st(request)
        c = s.intel.normalise_complaint(body.model_dump(), time.time())
        pred = s.engine.predict(c)
        pred.pop("_prior")
        pred.pop("_dist")
        s.audit.record(p, "PREDICT", c["beneficiary_account"][-4:], ip=ip(request))
        return {"complaint": c, "prediction": pred}

    @app.post("/api/v1/withdrawals", status_code=201)
    def report_withdrawal(body: WithdrawalIn, request: Request,
                          p: Principal = Depends(require(INGEST_SERVICE, BANK_OFFICER, I4C_ADMIN))):
        s = st(request)
        out = s.intel.report_withdrawal(body.model_dump(), source="bank-api",
                                        bank_scope=p.bank_code if p.role == BANK_OFFICER else None)
        s.audit.record(p, "REPORT_CASHOUT", out["withdrawal"]["withdrawal_id"], {"complaint": out["withdrawal"]["complaint_id"]}, ip(request))
        return out

    # ------------------------------------------------------------------ risk & GIS
    def _check_category(category: str | None) -> str | None:
        if category and category not in CATEGORIES:
            raise HTTPException(422, "unknown category")
        return category or None

    @app.get("/api/v1/risk/districts")
    def risk_districts(request: Request, category: str | None = None, state: str | None = None, p: Principal = Depends(any_user)):
        s = st(request)
        now = time.time()
        rows = s.intel.district_risk(now, _check_category(category))
        if state:
            rows = [r for r in rows if r["state_code"] == state]
        return {"generated_at": now, "category": category, "rows": rows,
                "totals": {"forecast_24h": round(sum(r["forecast_24h"] for r in rows), 1),
                           "pending_exposure": round(sum(r["pending_exposure"] for r in rows), 1),
                           "amount_at_risk": round(sum(r["amount_at_risk"] for r in rows)),
                           "high_or_critical": sum(r["risk_level"] in ("HIGH", "CRITICAL") for r in rows)}}

    @app.get("/api/v1/risk/heatmap")
    def heatmap(request: Request, layer: Literal["forecast", "observed"] = "forecast", category: str | None = None,
                state: str | None = None, district: str | None = None, start: float | None = None, end: float | None = None,
                p: Principal = Depends(any_user)):
        s = st(request)
        now = time.time()
        category = _check_category(category)
        if layer == "forecast":
            rows = s.intel.district_risk(now, category)
            if state:
                rows = [r for r in rows if r["state_code"] == state]
            if district:
                rows = [r for r in rows if r["code"] == district]
            return {"layer": layer, "generated_at": now, "districts": rows, "points": s.engine.heat_points(rows)}
        start = start or now - 7 * 86400
        end = end or now
        sql = ("SELECT w.point_id, w.lat, w.lon, w.district, w.state, COUNT(*) n, SUM(w.amount) amount FROM withdrawals w "
               "JOIN complaints c ON c.complaint_id=w.complaint_id WHERE w.withdrawal_time BETWEEN ? AND ?")
        params: list = [start, end]
        for col, val in (("c.category", category), ("w.state", state), ("w.district", district)):
            if val:
                sql += f" AND {col}=?"
                params.append(val)
        pts = s.db.all(sql + " GROUP BY w.point_id, w.lat, w.lon, w.district, w.state", params)
        agg: dict[str, dict] = {}
        for r in pts:
            a = agg.setdefault(r["district"], {"count": 0, "amount": 0.0})
            a["count"] += r["n"]
            a["amount"] += r["amount"] or 0
        top = max((r["n"] for r in pts), default=1)
        districts = sorted(({**district_dict(INDEX[k]), "observed_cashouts": v["count"], "observed_amount": round(v["amount"])}
                            for k, v in agg.items()), key=lambda r: -r["observed_cashouts"])
        return {"layer": layer, "generated_at": now, "start": start, "end": end, "districts": districts,
                "points": [[r["lat"], r["lon"], round(r["n"] / top, 4)] for r in pts]}

    @app.get("/api/v1/risk/districts/{code}")
    def drilldown(code: str, request: Request, category: str | None = None, start: float | None = None,
                  end: float | None = None, p: Principal = Depends(any_user)):
        s = st(request)
        if code not in INDEX:
            raise HTTPException(404, "unknown district")
        now = time.time()
        category = _check_category(category)
        start = start or now - 30 * 86400
        end = end or now
        cat_sql, cat_p = (" AND c.category=?", [category]) if category else ("", [])
        base = ("FROM withdrawals w JOIN complaints c ON c.complaint_id=w.complaint_id "
                f"WHERE w.district=? AND w.withdrawal_time BETWEEN ? AND ?{cat_sql}")
        params = [code, start, end, *cat_p]
        hourly = [0] * 24
        for r in s.db.all(f"SELECT CAST(((w.withdrawal_time/3600.0) + {IST_OFFSET_H}) AS INTEGER) % 24 h, COUNT(*) n {base} GROUP BY h", params):
            hourly[int(r["h"])] = r["n"]
        daily = s.db.all(f"SELECT CAST((w.withdrawal_time + {IST_OFFSET_H * 3600}) / 86400 AS INTEGER) d, COUNT(*) n, SUM(w.amount) amount "
                         f"{base} GROUP BY d ORDER BY d", params)
        cats = s.db.all(f"SELECT c.category, COUNT(*) n, SUM(w.amount) amount {base} GROUP BY c.category ORDER BY n DESC", params)
        channels = s.db.all(f"SELECT w.channel, COUNT(*) n {base} GROUP BY w.channel ORDER BY n DESC", params)
        points = s.db.all(f"SELECT w.point_id, w.lat, w.lon, w.channel, COUNT(*) n, SUM(w.amount) amount {base} "
                          "GROUP BY w.point_id ORDER BY n DESC LIMIT 8", params)
        banks = s.db.all(f"SELECT c.beneficiary_bank bank, COUNT(*) n {base} GROUP BY bank ORDER BY n DESC LIMIT 6", params)
        risk = next((r for r in s.intel.district_risk(now, category) if r["code"] == code), None)
        clause, aparams = alert_scope(p)
        alerts = [s.alerts.card(parse_alert(a)) for a in s.db.all(
            f"SELECT * FROM alerts WHERE target_districts LIKE ? AND {clause} ORDER BY created_at DESC LIMIT 10",
            (f"%|{code}|%", *aparams))]
        recent = []
        if p.is_lea:
            for r in s.db.all(f"SELECT w.withdrawal_id, w.withdrawal_time, w.point_id, w.channel, w.amount, w.account_no, "
                              f"c.complaint_id, c.category, c.beneficiary_bank {base} ORDER BY w.withdrawal_time DESC LIMIT 15", params):
                recent.append(r)
        return {"district": district_dict(INDEX[code]), "risk": risk, "hourly_ist": hourly,
                "daily": [{"day": r["d"] * 86400 - IST_OFFSET_H * 3600, "count": r["n"], "amount": r["amount"]} for r in daily],
                "categories": cats, "channels": channels, "top_points": points, "banks": banks, "alerts": alerts,
                "recent_cashouts": recent, "start": start, "end": end}

    # ------------------------------------------------------------------ alerts
    def _visible_alert(s: AppState, p: Principal, alert_id: int) -> dict:
        a = s.alerts.get(alert_id)
        if not a or not alert_visible(p, a):
            raise HTTPException(404, "alert not found")
        return a

    @app.get("/api/v1/alerts")
    def list_alerts(request: Request, status: str | None = None, severity: str | None = None, type: str | None = None,
                    district: str | None = None, min_severity: str | None = None, since: float | None = None,
                    q: str | None = Query(default=None, max_length=64), limit: int = Query(default=100, le=500),
                    p: Principal = Depends(any_user)):
        s = st(request)
        clause, params = alert_scope(p)
        sql = f"SELECT * FROM alerts WHERE {clause}"
        params = list(params)
        if status == "OPEN":
            sql += " AND status IN ('NEW','ACKNOWLEDGED','IN_PROGRESS')"
        elif status:
            sql += " AND status=?"
            params.append(status)
        for col, val in (("severity", severity), ("type", type)):
            if val:
                sql += f" AND {col}=?"
                params.append(val)
        if min_severity in SEVERITY_RANK:
            sql += " AND severity IN (%s)" % ",".join("?" * (len(SEVERITIES) - SEVERITY_RANK[min_severity]))
            params += SEVERITIES[SEVERITY_RANK[min_severity]:]
        if district:
            sql += " AND target_districts LIKE ?"
            params.append(f"%|{district}|%")
        if since:
            sql += " AND updated_at>=?"
            params.append(since)
        if q:
            sql += " AND (ref LIKE ? OR complaint_ids LIKE ? OR account_no LIKE ? OR title LIKE ?)"
            params += [f"%{q}%"] * 4
        rows = s.db.all(sql + " ORDER BY created_at DESC LIMIT ?", (*params, limit))
        return {"alerts": [s.alerts.card(parse_alert(r)) for r in rows]}

    @app.get("/api/v1/alerts/summary")
    def alert_summary(request: Request, p: Principal = Depends(any_user)):
        s = st(request)
        clause, params = alert_scope(p)
        since = time.time() - 86400
        by_sev = {r["severity"]: r["n"] for r in s.db.all(
            f"SELECT severity, COUNT(*) n FROM alerts WHERE {clause} AND status IN ('NEW','ACKNOWLEDGED','IN_PROGRESS') GROUP BY severity", params)}
        by_type = {r["type"]: r["n"] for r in s.db.all(
            f"SELECT type, COUNT(*) n FROM alerts WHERE {clause} AND created_at>=? GROUP BY type", (*params, since))}
        new = s.db.scalar(f"SELECT COUNT(*) FROM alerts WHERE {clause} AND status='NEW'", params)
        return {"open_by_severity": by_sev, "last24h_by_type": by_type, "unacknowledged": new}

    @app.get("/api/v1/alerts/stream")
    async def alert_stream(request: Request, token: str):
        s = st(request)
        try:
            p = decode_token(token, s.settings.secret_key, purpose="stream")
        except jwt.PyJWTError:
            raise HTTPException(401, "invalid stream token") from None
        sid, queue = s.broker.subscribe(p, asyncio.get_running_loop())

        async def gen():
            try:
                yield "event: hello\ndata: {}\n\n"
                while not await request.is_disconnected():
                    try:
                        ev = await asyncio.wait_for(queue.get(), timeout=15)
                        yield f"event: {ev['event']}\ndata: {json.dumps(ev, default=str)}\n\n"
                    except asyncio.TimeoutError:
                        yield ": keep-alive\n\n"
            finally:
                s.broker.unsubscribe(sid)

        return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    @app.get("/api/v1/alerts/{alert_id}")
    def get_alert(alert_id: int, request: Request, p: Principal = Depends(any_user)):
        s = st(request)
        a = _visible_alert(s, p, alert_id)
        s.audit.record(p, "VIEW_ALERT", a["ref"], ip=ip(request))
        actions = s.db.all("SELECT username, action, note, created_at FROM alert_actions WHERE alert_id=? ORDER BY id", (alert_id,))
        deliveries = s.db.all("SELECT channel, recipient, status, provider, attempts, created_at, sent_at FROM deliveries "
                              "WHERE alert_id=? ORDER BY id", (alert_id,))
        if not p.is_admin:  # officers see delivery status for their own notifications only
            deliveries = [d for d in deliveries if d["recipient"] == p.username]
        cases = s.db.all("SELECT id, ref, status FROM cases WHERE alert_id=?", (alert_id,))
        out = {**s.alerts.card(a), "payload": a["payload"], "outcome": a["outcome"], "account_no": a["account_no"],
               "complaint_ids": a["complaint_ids_list"], "acknowledged_by": a["acknowledged_by"],
               "acknowledged_at": a["acknowledged_at"], "assigned_to": a["assigned_to"], "actions": actions,
               "deliveries": deliveries, "cases": cases}
        if p.role == BANK_OFFICER and a["payload"].get("complaint"):
            out["payload"] = {**a["payload"], "complaint": {k: v for k, v in a["payload"]["complaint"].items()
                                                            if k not in ("victim_district",)}}
        return out

    @app.post("/api/v1/alerts/{alert_id}/status")
    def alert_status(alert_id: int, body: StatusIn, request: Request, p: Principal = Depends(any_user)):
        s = st(request)
        if body.status not in ALERT_STATUSES:
            raise HTTPException(422, f"status must be one of {ALERT_STATUSES}")
        a = _visible_alert(s, p, alert_id)
        updated = s.alerts.set_status(alert_id, p, body.status, body.note, body.assigned_to)
        s.audit.record(p, f"ALERT_{body.status}", a["ref"], {"note": body.note}, ip(request))
        return s.alerts.card(updated)

    @app.get("/api/v1/alerts/{alert_id}/report", response_class=HTMLResponse)
    def alert_report(alert_id: int, request: Request, p: Principal = Depends(any_user)):
        s = st(request)
        a = _visible_alert(s, p, alert_id)
        actions = s.db.all("SELECT * FROM alert_actions WHERE alert_id=? ORDER BY id", (alert_id,))
        deliveries = s.db.all("SELECT * FROM deliveries WHERE alert_id=? ORDER BY id", (alert_id,))
        s.audit.record(p, "REPORT_ALERT", a["ref"], ip=ip(request))
        return HTMLResponse(reports.alert_report(a, actions, deliveries, p, time.time()),
                            headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})

    # ------------------------------------------------------------------ cases & evidence
    def _case(s: AppState, p: Principal, case_id: int) -> dict:
        c = s.cases.visible(p, case_id)
        if not c:
            raise HTTPException(404, "case not found")
        return c

    @app.get("/api/v1/cases")
    def list_cases(request: Request, status: str | None = None, p: Principal = Depends(any_user)):
        return {"cases": st(request).cases.list(p, status)}

    @app.post("/api/v1/cases", status_code=201)
    def create_case(body: CaseIn, request: Request, p: Principal = Depends(any_user)):
        s = st(request)
        alert = _visible_alert(s, p, body.alert_id) if body.alert_id else None
        c = s.cases.create(p, body.title, alert)
        if alert and alert["status"] in ("NEW", "ACKNOWLEDGED"):
            s.alerts.set_status(alert["id"], p, "IN_PROGRESS", f"Case {c['ref']} opened")
        s.audit.record(p, "CASE_CREATE", c["ref"], {"alert": alert and alert["ref"]}, ip(request))
        return c

    @app.get("/api/v1/cases/{case_id}")
    def get_case(case_id: int, request: Request, p: Principal = Depends(any_user)):
        s = st(request)
        _case(s, p, case_id)
        s.audit.record(p, "VIEW_CASE", str(case_id), ip=ip(request))
        return s.cases.detail(case_id)

    @app.post("/api/v1/cases/{case_id}/notes", status_code=201)
    def add_note(case_id: int, body: NoteIn, request: Request, p: Principal = Depends(any_user)):
        s = st(request)
        c = _case(s, p, case_id)
        note = s.cases.add_note(p, case_id, body.body)
        s.audit.record(p, "CASE_NOTE", c["ref"], ip=ip(request))
        return note

    @app.post("/api/v1/cases/{case_id}/status")
    def case_status(case_id: int, body: CaseStatusIn, request: Request, p: Principal = Depends(any_user)):
        s = st(request)
        c = _case(s, p, case_id)
        try:
            s.cases.update_status(case_id, body.status, body.assigned_to)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        s.audit.record(p, "CASE_STATUS", c["ref"], {"status": body.status}, ip(request))
        return s.cases.detail(case_id)

    @app.post("/api/v1/cases/{case_id}/evidence", status_code=201)
    async def upload_evidence(case_id: int, request: Request, file: UploadFile = File(...), description: str = Form(""),
                              p: Principal = Depends(any_user)):
        s = st(request)
        c = _case(s, p, case_id)
        limit = s.settings.max_evidence_mb * 1024 * 1024
        data = await file.read(limit + 1)
        if len(data) > limit:
            raise HTTPException(413, f"evidence larger than {s.settings.max_evidence_mb} MB")
        ev = await run_in_threadpool(s.cases.add_evidence, p, case_id, file.filename or "evidence.bin",
                                     file.content_type or "application/octet-stream", data, description)
        s.audit.record(p, "EVIDENCE_UPLOAD", c["ref"], {"evidence": ev["id"], "sha256": ev["sha256"]}, ip(request))
        return ev

    def _evidence(s: AppState, p: Principal, evidence_id: int) -> dict:
        ev = s.cases.evidence_row(evidence_id)
        if not ev:
            raise HTTPException(404, "evidence not found")
        _case(s, p, ev["case_id"])
        return ev

    @app.get("/api/v1/evidence/{evidence_id}/download")
    def download_evidence(evidence_id: int, request: Request, p: Principal = Depends(any_user)):
        s = st(request)
        ev = _evidence(s, p, evidence_id)
        data = s.cases.read_evidence(p, ev)
        s.audit.record(p, "EVIDENCE_DOWNLOAD", str(evidence_id), {"sha256": ev["sha256"]}, ip(request))
        return Response(data, media_type="application/octet-stream",
                        headers={"Content-Disposition": f'attachment; filename="{ev["filename"]}"', "X-Evidence-SHA256": ev["sha256"]})

    @app.post("/api/v1/evidence/{evidence_id}/verify")
    def verify_evidence(evidence_id: int, request: Request, p: Principal = Depends(any_user)):
        s = st(request)
        out = s.cases.verify_evidence(p, _evidence(s, p, evidence_id))
        s.audit.record(p, "EVIDENCE_VERIFY", str(evidence_id), out, ip(request))
        return out

    @app.get("/api/v1/cases/{case_id}/report", response_class=HTMLResponse)
    def case_report(case_id: int, request: Request, p: Principal = Depends(any_user)):
        s = st(request)
        _case(s, p, case_id)
        case = s.cases.detail(case_id)
        alert = s.alerts.get(case["alert_id"]) if case.get("alert_id") else None
        s.audit.record(p, "REPORT_CASE", case["ref"], ip=ip(request))
        return HTMLResponse(reports.case_report(case, alert, p, time.time()),
                            headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})

    # ------------------------------------------------------------------ networks
    @app.get("/api/v1/network/clusters")
    def clusters(request: Request, limit: int = Query(default=50, le=500), emerging: bool = False, p: Principal = Depends(lea)):
        s = st(request)
        snap = s.intel.pattern_snapshot(time.time())
        rows = [c for c in snap["clusters"] if c["emerging"] or not emerging]
        return {"generated_at": snap["generated_at"], "total": len(snap["clusters"]),
                "emerging": sum(c["emerging"] for c in snap["clusters"]),
                "clusters": [{**c, "members": c["members"][:50]} for c in rows[:limit]]}

    @app.get("/api/v1/network/suspects")
    def suspects(request: Request, limit: int = Query(default=100, le=500),
                 p: Principal = Depends(require(I4C_ADMIN, STATE_OFFICER, DISTRICT_OFFICER, BANK_OFFICER))):
        s = st(request)
        snap = s.intel.pattern_snapshot(time.time())
        rows = snap["suspects"]
        if p.role == BANK_OFFICER:
            rows = [r for r in rows if r["bank"] == p.bank_code]
        elif not p.is_admin:
            rows = [{**r, "account_no": mask_account(r["account_no"])} for r in rows]
        return {"generated_at": snap["generated_at"], "suspects": rows[:limit]}

    # ------------------------------------------------------------------ model
    @app.get("/api/v1/model/metrics")
    def model_metrics(request: Request, p: Principal = Depends(any_user)):
        s = st(request)
        return {"offline": s.engine.metrics, "live": s.intel.live_metrics(), "engine": s.engine.stats()}

    # ------------------------------------------------------------------ admin / operations
    @app.post("/api/v1/admin/simulate")
    def simulate(body: SimulateIn, request: Request, p: Principal = Depends(admin)):
        s = st(request)
        out = s.intel.simulate(body.n)
        s.audit.record(p, "SIMULATE", str(body.n), ip=ip(request))
        return {"created": [{"complaint_id": o["complaint"]["complaint_id"], "alert": o["alert"]} for o in out],
                "pending_bank_feed": len(s.intel.pending_feed)}

    @app.post("/api/v1/admin/bank-feed/release")
    def release_feed(request: Request, p: Principal = Depends(admin)):
        s = st(request)
        out = s.intel.release_bank_feed()
        return {"released": len(out), "feedback": [f for o in out for f in o["feedback"]]}

    @app.post("/api/v1/admin/demo-stream")
    def demo_stream(body: ToggleIn, request: Request, p: Principal = Depends(admin)):
        s = st(request)
        if body.enabled and s.intel.world is None:
            raise HTTPException(409, "no synthetic world loaded")
        s.intel.demo_stream_enabled = body.enabled
        s.audit.record(p, "DEMO_STREAM", str(body.enabled), ip=ip(request))
        return {"enabled": s.intel.demo_stream_enabled, "interval_s": s.settings.demo_stream_interval_s}

    @app.get("/api/v1/admin/demo-stream")
    def demo_stream_state(request: Request, p: Principal = Depends(admin)):
        s = st(request)
        return {"enabled": s.intel.demo_stream_enabled, "interval_s": s.settings.demo_stream_interval_s,
                "pending_bank_feed": len(s.intel.pending_feed), "available": s.intel.world is not None}

    @app.post("/api/v1/admin/scan")
    def scan(body: ScanIn, request: Request, p: Principal = Depends(admin)):
        s = st(request)
        out = {}
        if body.kind in ("hotspot", "all"):
            out["hotspot"] = s.intel.hotspot_scan()
        if body.kind in ("mule", "all"):
            out["mule"] = s.intel.mule_scan()
        s.audit.record(p, "SCAN", body.kind, {k: len(v) for k, v in out.items()}, ip(request))
        return out

    @app.get("/api/v1/admin/deliveries")
    def deliveries(request: Request, channel: str | None = None, status: str | None = None,
                   limit: int = Query(default=200, le=1000), p: Principal = Depends(admin)):
        s = st(request)
        sql, params = ("SELECT d.id, d.alert_id, a.ref, a.severity, d.channel, d.recipient, d.address, d.status, d.provider, "
                       "d.attempts, d.subject, d.body, d.error, d.created_at, d.sent_at FROM deliveries d JOIN alerts a ON a.id=d.alert_id WHERE 1=1"), []
        for col, val in (("d.channel", channel), ("d.status", status)):
            if val:
                sql += f" AND {col}=?"
                params.append(val)
        rows = s.db.all(sql + " ORDER BY d.id DESC LIMIT ?", (*params, limit))
        stats = s.db.all("SELECT channel, status, COUNT(*) n FROM deliveries GROUP BY channel, status")
        return {"deliveries": rows, "stats": stats}

    @app.get("/api/v1/admin/audit")
    def audit(request: Request, limit: int = Query(default=200, le=2000), p: Principal = Depends(admin)):
        return {"entries": st(request).db.all("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))}

    @app.get("/api/v1/admin/audit/verify")
    def audit_verify(request: Request, p: Principal = Depends(admin)):
        return st(request).audit.verify()

    @app.get("/api/v1/admin/users")
    def users(request: Request, p: Principal = Depends(admin)):
        return {"users": st(request).db.all("SELECT id, username, full_name, role, state_code, district_code, bank_code, active "
                                            "FROM users ORDER BY role, username")}

    if WEB_DIR.exists():
        app.mount("/", StaticFiles(directory=WEB_DIR, html=True), name="web")
    return app


async def _background_loop(state: AppState) -> None:
    """Demo stream ticks, release of simulated bank feed, and periodic hotspot / mule scans."""
    while True:
        await asyncio.sleep(state.settings.demo_stream_interval_s)
        try:
            if state.intel.demo_stream_enabled:
                await run_in_threadpool(state.intel.demo_tick)
            else:
                await run_in_threadpool(state.intel.release_bank_feed)
            if time.time() - state.last_scan > 3600:
                state.last_scan = time.time()
                await run_in_threadpool(state.intel.hotspot_scan)
                await run_in_threadpool(state.intel.mule_scan)
        except asyncio.CancelledError:
            raise
        except Exception:  # keep the loop alive; errors are logged
            log.exception("background loop iteration failed")
