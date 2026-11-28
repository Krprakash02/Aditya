"""API tests: auth, RBAC + jurisdiction scoping, ingestion -> alert -> delivery -> feedback, evidence, audit."""

import hashlib
import time

import jwt
import pytest

from cybershield.alerts.channels import sign_webhook, sms_text
from cybershield.alerts.rules import forecast_severity
from cybershield.security import create_token, Principal

from .conftest import PASSWORD, login


def _complaint(account, **kw):
    now = time.time()
    body = {"victim_district": "DL-NDL", "category": "INVESTMENT_SCAM", "amount": 650_000, "payment_mode": "IMPS",
            "beneficiary_account": account, "beneficiary_bank": "BK03", "beneficiary_branch_district": "JH-RAN",
            "fraud_time": now - 1800, "complaint_time": now, "beneficiary_devices": ["DV-TEST-0001"]}
    body.update(kw)
    return body


# ---------------------------------------------------------------------- auth
def test_health_and_meta(client):
    assert client.get("/healthz").json()["status"] == "ok"
    meta = client.get("/api/meta").json()
    assert len(meta["districts"]) > 40 and meta["demo_mode"] is True


def test_login_rejects_bad_password_and_throttles(client):
    for _ in range(5):
        assert client.post("/api/auth/login", json={"username": "dl.cyber", "password": "wrong"}).status_code == 401
    r = client.post("/api/auth/login", json={"username": "dl.cyber", "password": PASSWORD})
    assert r.status_code == 429  # locked out even with the right password


def test_protected_endpoints_require_auth(client):
    assert client.get("/api/v1/alerts").status_code == 401
    assert client.get("/api/v1/alerts", headers={"Authorization": "Bearer nonsense"}).status_code == 401


def test_stream_tokens_cannot_be_used_as_session_tokens(client, settings):
    p = Principal("admin", "i4c_admin")
    stream = create_token(p, settings.secret_key, 5, purpose="stream")
    assert client.get("/api/v1/alerts", headers={"Authorization": "Bearer " + stream}).status_code == 401
    expired = jwt.encode({"sub": "admin", "role": "i4c_admin", "exp": int(time.time()) - 10}, settings.secret_key, algorithm="HS256")
    assert client.get("/api/v1/alerts", headers={"Authorization": "Bearer " + expired}).status_code == 401


def test_security_headers(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    assert client.get("/healthz").headers["x-content-type-options"] == "nosniff"


# ---------------------------------------------------------------------- RBAC & scoping
def test_jurisdiction_scoping(client):
    h = login(client, "jamtara.io")
    alerts = client.get("/api/v1/alerts?status=&limit=500", headers=h).json()["alerts"]
    assert alerts, "seeded data should contain alerts for Jamtara"
    assert all("JH-JAM" in a["target_districts"] for a in alerts)
    hb = login(client, "bk03.nodal")
    bank_alerts = client.get("/api/v1/alerts?status=&limit=500", headers=hb).json()["alerts"]
    assert bank_alerts and all(a["bank_code"] == "BK03" for a in bank_alerts)
    assert {a["type"] for a in bank_alerts} <= {"WITHDRAWAL_FORECAST", "MULE_NETWORK"}
    other = next(a for a in client.get("/api/v1/alerts?status=&limit=500", headers=login(client, "admin")).json()["alerts"]
                 if "JH-JAM" not in a["target_districts"] and a["type"] == "WITHDRAWAL_FORECAST")
    assert client.get(f"/api/v1/alerts/{other['id']}", headers=h).status_code == 404  # no existence leak


def test_role_restrictions(client, creds):
    hb = login(client, "bk03.nodal")
    assert client.post("/api/v1/complaints", json=_complaint("BK03999999990000"), headers=hb).status_code == 403
    assert client.get("/api/v1/network/clusters", headers=hb).status_code == 403
    assert client.post("/api/v1/admin/simulate", json={"n": 1}, headers=login(client, "jh.cyber")).status_code == 403
    sus = client.get("/api/v1/network/suspects", headers=hb).json()["suspects"]
    assert all(s["bank"] == "BK03" for s in sus)
    ingest = {"X-API-Key": creds["api_keys"]["ncrp_ingest"]}
    assert client.get("/api/v1/alerts", headers=ingest).status_code == 403  # machine key cannot read intelligence
    assert client.get("/api/v1/alerts", headers={"X-API-Key": "csk_invalid"}).status_code == 401


# ---------------------------------------------------------------------- end-to-end flow
def test_ingest_predict_alert_deliver_and_feedback(client, creds, admin):
    ingest = {"X-API-Key": creds["api_keys"]["ncrp_ingest"]}
    r = client.post("/api/v1/complaints", json=_complaint("BK03123400001111", complaint_id="NC-TEST-0001"), headers=ingest)
    assert r.status_code == 201, r.text
    out = r.json()
    pred = out["prediction"]
    probs = [d["probability"] for d in pred["districts"]]
    assert probs == sorted(probs, reverse=True) and 0 < sum(probs) <= 1.0001
    assert all(d["drivers"] for d in pred["districts"]) and pred["districts"][0]["cash_points"]
    assert pred["window"]["p90_at"] >= pred["window"]["median_at"]
    alert = out["alert"]
    assert out["alert_created"] and alert["type"] == "WITHDRAWAL_FORECAST"
    assert alert["severity"] in ("HIGH", "CRITICAL", "MEDIUM")

    detail = client.get(f"/api/v1/alerts/{alert['id']}", headers=admin).json()
    channels = {d["channel"] for d in detail["deliveries"]}
    assert "webhook" in channels  # BK03's FI gateway
    assert all(d["status"] == "OUTBOX" for d in detail["deliveries"])
    sms = [d for d in client.get("/api/v1/admin/deliveries?channel=sms&limit=1000", headers=admin).json()["deliveries"]
           if d["alert_id"] == alert["id"]]
    for d in sms:
        assert "BK03123400001111" not in d["body"] and len(d["body"]) <= 320  # SMS is masked

    # duplicate account + same top district within the dedup window merges instead of re-alerting
    r2 = client.post("/api/v1/complaints", json=_complaint("BK03123400001111", complaint_id="NC-TEST-0002"), headers=ingest)
    assert r2.json()["alert_created"] is False and r2.json()["alert"]["id"] == alert["id"]
    assert client.post("/api/v1/complaints", json=_complaint("BK03123400001111", complaint_id="NC-TEST-0002"),
                       headers=ingest).status_code == 422  # idempotency: same complaint twice is rejected

    # the beneficiary bank reports the actual cash-out -> feedback attached to the alert
    top = pred["districts"][0]
    bank = {"X-API-Key": creds["api_keys"]["bk01_feed"]}
    assert client.post("/api/v1/withdrawals", json={"complaint_id": "NC-TEST-0001", "district": top["code"], "amount": 20000},
                       headers=bank).status_code == 403  # BK01 cannot report on a BK03 account
    w = client.post("/api/v1/withdrawals", json={"complaint_id": "NC-TEST-0001", "point_id": top["cash_points"][0]["point_id"],
                                                 "amount": 20000}, headers=login(client, "bk03.nodal"))
    assert w.status_code == 201, w.text
    fb = w.json()["feedback"][0]
    assert fb["predicted_rank"] == 1 and fb["point_predicted"] is True
    after = client.get(f"/api/v1/alerts/{alert['id']}", headers=admin).json()
    assert after["outcome"]["top1_hit"] is True
    assert client.get("/api/v1/model/metrics", headers=admin).json()["live"]["alerts_with_feedback"] >= 1


def test_validation_errors(client, admin):
    bad = _complaint("BK03000011112222", category="NOT_A_CATEGORY")
    assert client.post("/api/v1/complaints", json=bad, headers=admin).status_code == 422
    bad = _complaint("BK03000011112222", victim_district="XX-NOPE")
    assert client.post("/api/v1/predict", json=bad, headers=admin).status_code == 422
    assert client.post("/api/v1/withdrawals", json={"complaint_id": "NOPE", "district": "DL-NDL"}, headers=admin).status_code == 422


def test_predict_is_side_effect_free(client, admin):
    before = client.get("/api/v1/alerts/summary", headers=admin).json()
    r = client.post("/api/v1/predict", json=_complaint("BK03555500006666"), headers=login(client, "jh.cyber"))
    assert r.status_code == 200 and len(r.json()["prediction"]["districts"]) == 5
    assert client.get("/api/v1/alerts/summary", headers=admin).json() == before


def test_risk_views(client):
    h = login(client, "rj.cyber")
    risk = client.get("/api/v1/risk/districts", headers=h).json()
    assert risk["rows"] and {"risk_level", "forecast_24h", "pending_exposure"} <= set(risk["rows"][0])
    heat = client.get("/api/v1/risk/heatmap?layer=forecast&category=UPI_FRAUD", headers=h).json()
    assert heat["points"] and all(len(p) == 3 for p in heat["points"])
    obs = client.get("/api/v1/risk/heatmap?layer=observed&state=JH", headers=h).json()
    assert all(d["state_code"] == "JH" for d in obs["districts"])
    drill = client.get("/api/v1/risk/districts/JH-JAM", headers=h).json()
    assert len(drill["hourly_ist"]) == 24
    assert all("JH-JAM" in a["target_districts"] and "RJ" in a["target_states"] for a in drill["alerts"])  # still scoped
    assert client.get("/api/v1/risk/districts/XX-NOPE", headers=h).status_code == 404


def test_scans_and_simulation(client, admin):
    out = client.post("/api/v1/admin/scan", json={"kind": "all"}, headers=admin).json()
    assert "hotspot" in out and "mule" in out
    sim = client.post("/api/v1/admin/simulate", json={"n": 3}, headers=admin).json()
    assert len(sim["created"]) == 3


# ---------------------------------------------------------------------- cases & evidence
def test_case_evidence_chain_of_custody(client, settings):
    h = login(client, "jamtara.io")
    alert = client.get("/api/v1/alerts?status=&limit=1", headers=h).json()["alerts"][0]
    case = client.post("/api/v1/cases", json={"title": "Test case", "alert_id": alert["id"]}, headers=h).json()
    assert case["district_code"] == "JH-JAM"
    assert client.get(f"/api/v1/alerts/{alert['id']}", headers=h).json()["status"] == "IN_PROGRESS"
    data = b"bank statement row 42"
    ev = client.post(f"/api/v1/cases/{case['id']}/evidence", headers=h, data={"description": "stmt"},
                     files={"file": ("../../etc/passwd", data, "text/plain")}).json()
    assert ev["sha256"] == hashlib.sha256(data).hexdigest()
    assert ev["filename"] == "passwd"  # path components stripped
    dl = client.get(f"/api/v1/evidence/{ev['id']}/download", headers=h)
    assert dl.content == data and dl.headers["x-evidence-sha256"] == ev["sha256"]
    assert client.post(f"/api/v1/evidence/{ev['id']}/verify", headers=h).json()["intact"] is True
    # another jurisdiction cannot see the case or its evidence
    other = login(client, "nuh.io")
    assert client.get(f"/api/v1/cases/{case['id']}", headers=other).status_code == 404
    assert client.get(f"/api/v1/evidence/{ev['id']}/download", headers=other).status_code == 404
    # tampering with the stored file is detected
    stored = next(settings.evidence_dir.rglob(ev["sha256"]))
    stored.chmod(0o640)
    stored.write_bytes(b"tampered")
    assert client.post(f"/api/v1/evidence/{ev['id']}/verify", headers=h).json()["intact"] is False
    detail = client.get(f"/api/v1/cases/{case['id']}", headers=h).json()
    actions = [c["action"] for c in detail["evidence"][0]["custody"]]
    assert actions[:3] == ["UPLOADED", "DOWNLOADED", "VERIFIED"]
    report = client.get(f"/api/v1/cases/{case['id']}/report", headers=h)
    assert report.status_code == 200 and "Evidence register" in report.text


def test_reports_escape_untrusted_content(client, admin):
    h = login(client, "jamtara.io")
    alert = client.get("/api/v1/alerts?status=&limit=1", headers=h).json()["alerts"][0]
    client.post(f"/api/v1/alerts/{alert['id']}/status", json={"status": "ACKNOWLEDGED", "note": "<script>alert(1)</script>"}, headers=h)
    html = client.get(f"/api/v1/alerts/{alert['id']}/report", headers=h)
    assert "<script>alert(1)</script>" not in html.text and "&lt;script&gt;" in html.text
    assert html.headers["content-security-policy"].startswith("default-src 'none'")


def test_audit_chain_detects_tampering(client, admin, settings):
    v = client.get("/api/v1/admin/audit/verify", headers=admin).json()
    assert v["intact"] is True and v["checked"] > 5
    from cybershield.storage import Database
    db = Database(settings.db_path)
    try:
        row = db.one("SELECT id, action FROM audit_log ORDER BY id LIMIT 1 OFFSET 2")
        db.execute("UPDATE audit_log SET action='EDITED' WHERE id=?", (row["id"],))
        assert client.get("/api/v1/admin/audit/verify", headers=admin).json() == {"intact": False, "broken_at_id": row["id"], "checked": 2}
        db.execute("UPDATE audit_log SET action=? WHERE id=?", (row["action"], row["id"]))
    finally:
        db.close()


# ---------------------------------------------------------------------- alert rules & channels
@pytest.mark.parametrize("amount,p1,p3,status,expected", [
    (600_000, 0.6, 0.9, "OPEN", "CRITICAL"),
    (600_000, 0.6, 0.9, "LIKELY_PASSED", "HIGH"),
    (150_000, 0.2, 0.4, "OPEN", "HIGH"),
    (30_000, 0.2, 0.4, "OPEN", "MEDIUM"),
    (5_000, 0.2, 0.4, "OPEN", "LOW"),
])
def test_forecast_severity(amount, p1, p3, status, expected):
    assert forecast_severity(amount, p1, p3, status) == expected


def test_webhook_signature_is_stable():
    sig = sign_webhook("secret", "1700000000", '{"a":1}')
    assert sig == sign_webhook("secret", "1700000000", '{"a":1}') and sig.startswith("sha256=")
    assert sig != sign_webhook("secret", "1700000001", '{"a":1}')


def test_sms_text_is_short_and_masked():
    alert = {"severity": "HIGH", "ref": "AL-1", "type": "WITHDRAWAL_FORECAST", "account_no": "BK01123456789012", "bank_code": "BK01",
             "title": "t", "payload": {"prediction": {"districts": [{"name": "Jamtara", "probability": 0.7}],
                                                      "window": {"status": "OPEN", "median_hours_after_fraud": 6.0}}}}
    text = sms_text(alert)
    assert "123456789012" not in text and "9012" in text and len(text) <= 320
