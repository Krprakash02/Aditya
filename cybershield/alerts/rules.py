"""Alert rules: turn model output into prioritised, actionable alert drafts."""

from __future__ import annotations

from dataclasses import dataclass, field

from ..geo import DISTRICTS, INDEX
from ..security import mask_account
from ..taxonomy import BANK_NAMES, CATEGORIES, SEVERITIES, SEVERITY_RANK
from ..timeutil import ist

# Severity thresholds for a WITHDRAWAL_FORECAST alert (rupees / probabilities). Tunable policy,
# not model output: I4C can trade alert volume against coverage without retraining anything.
CRITICAL_AMOUNT = 500_000
HIGH_AMOUNT = 100_000
MEDIUM_AMOUNT = 25_000
TARGET_MIN_PROB = 0.15


@dataclass
class AlertDraft:
    type: str
    severity: str
    title: str
    summary: str
    payload: dict
    created_at: float
    complaint_ids: list[str] = field(default_factory=list)
    account_no: str | None = None
    bank_code: str | None = None
    target_states: list[str] = field(default_factory=list)
    target_districts: list[str] = field(default_factory=list)
    dedup_key: str | None = None


def forecast_severity(amount: float, top_prob: float, top3_prob: float, window_status: str) -> str:
    if amount >= CRITICAL_AMOUNT and top3_prob >= 0.5:
        sev = "CRITICAL"
    elif amount >= HIGH_AMOUNT or (top_prob >= 0.6 and amount >= MEDIUM_AMOUNT):
        sev = "HIGH"
    elif top_prob >= 0.35 or amount >= MEDIUM_AMOUNT:
        sev = "MEDIUM"
    else:
        sev = "LOW"
    if window_status == "LIKELY_PASSED" and SEVERITY_RANK[sev] >= SEVERITY_RANK["HIGH"]:
        sev = SEVERITIES[SEVERITY_RANK[sev] - 1]  # cash probably already out: trace, don't deploy
    return sev


def _window_text(window: dict) -> str:
    if window["status"] == "LIKELY_PASSED":
        return "cash-out likely already happened - prioritise trail tracing and freezing onward transfers"
    return f"expected around {ist(window['median_at'])} (90% by {ist(window['p90_at'])})"


def rupees(x: float) -> str:
    """Indian-style amount for alert text: lakh / crore rather than western thousands."""
    x = float(x or 0)
    if x >= 1e7:
        return f"Rs {x / 1e7:.2f} crore"
    if x >= 1e5:
        return f"Rs {x / 1e5:.1f} lakh"
    return f"Rs {x:,.0f}"


def public_prediction(pred: dict) -> dict:
    return {k: v for k, v in pred.items() if not k.startswith("_")}


def forecast_alert(c: dict, pred: dict, now: float) -> AlertDraft:
    top = pred["districts"][0]
    targets = [d for d in pred["districts"][:3] if d["probability"] >= TARGET_MIN_PROB] or [top]
    cat = CATEGORIES.get(c["category"])
    sev = forecast_severity(float(c["amount"]), top["probability"], pred["top3_probability"], pred["window"]["status"])
    masked = mask_account(c["beneficiary_account"])
    places = ", ".join(f"{d['name']} ({d['state_code']}) {d['probability']:.0%}" for d in pred["districts"][:3])
    points = ", ".join(p["point_id"] for p in top["cash_points"][:3])
    return AlertDraft(
        type="WITHDRAWAL_FORECAST",
        severity=sev,
        title=f"Likely cash-out in {top['name']}, {top['state_code']} ({top['probability']:.0%})",
        summary=(f"{rupees(c['amount'])} {cat.label if cat else c['category']} complaint {c['complaint_id']}. "
                 f"Beneficiary a/c {masked} ({c['beneficiary_bank']}). Likely cash-out: {places}. "
                 f"Window: {_window_text(pred['window'])}."),
        payload={
            "complaint": {k: c.get(k) for k in ("complaint_id", "category", "amount", "payment_mode", "victim_district",
                                                "victim_state", "fraud_time", "complaint_time", "beneficiary_account",
                                                "beneficiary_bank")},
            "prediction": public_prediction(pred),
            "recommended_actions": {
                "bank": [f"Mark lien / debit-freeze on a/c {c['beneficiary_account']} via CFCFRMS and trace onward transfers",
                         f"Flag cash withdrawals by linked accounts at {points or 'the listed cash points'}",
                         "Preserve ATM / BC-point CCTV and transaction logs for the window"],
                "lea": [f"Alert ATM and BC-point operators in {', '.join(d['name'] for d in targets)}",
                        "Position a field team near the top cash points during the predicted window",
                        "Coordinate with the beneficiary bank's nodal officer for real-time hold"],
                "i4c": ["Coordinate the inter-state response if victim and cash-out states differ"],
            },
        },
        created_at=now,
        complaint_ids=[c["complaint_id"]],
        account_no=c["beneficiary_account"],
        bank_code=c["beneficiary_bank"],
        target_states=sorted({d["state_code"] for d in targets}),
        target_districts=[d["code"] for d in targets],
        dedup_key=f"WF:{c['beneficiary_account']}:{top['code']}",
    )


def hotspot_alerts(risk_rows: list[dict], top_points: dict[str, list[dict]], now: float, day_key: str) -> list[AlertDraft]:
    out = []
    for r in risk_rows:
        if r["risk_level"] not in ("HIGH", "CRITICAL") or r["risk_score"] < 3:
            continue
        pts = top_points.get(r["code"], [])
        out.append(AlertDraft(
            type="HOTSPOT_RISK",
            severity=r["risk_level"],
            title=f"{r['name']}, {r['state_code']}: {r['risk_level'].lower()} cash-out risk next 24h",
            summary=(f"Forecast {r['forecast_24h']:.1f} cash-out events plus {r['pending_exposure']:.1f} expected from open "
                     f"complaints ({rupees(r['amount_at_risk'])} at risk). Risk index {r['risk_index']:.0f}/100."),
            payload={"risk": r, "top_cash_points": pts,
                     "recommended_actions": {"lea": ["Deploy special team / patrol to listed cash points",
                                                     "Brief local bank branches and BC agents on suspicious bulk cash-outs"]}},
            created_at=now,
            target_states=[r["state_code"]],
            target_districts=[r["code"]],
            dedup_key=f"HS:{r['code']}:{day_key}",
        ))
    return out


def surge_alert(code: str, z: float, last24: float, baseline: float, now: float, day_key: str) -> AlertDraft:
    d = DISTRICTS[INDEX[code]]
    return AlertDraft(
        type="SURGE",
        severity="HIGH" if z >= 4 else "MEDIUM",
        title=f"Cash-out surge in {d.name}, {d.state_code} ({last24:.0f} in 24h vs {baseline:.1f}/day)",
        summary=f"Cash-outs linked to complaints in {d.name} are {z:.1f} standard deviations above the 28-day baseline.",
        payload={"district": code, "z_score": round(z, 2), "last24": last24, "baseline_daily": round(baseline, 2)},
        created_at=now,
        target_states=[d.state_code],
        target_districts=[code],
        dedup_key=f"SG:{code}:{day_key}",
    )


def mule_alert(bank: str, suspects: list[dict], now: float, day_key: str) -> AlertDraft:
    top = suspects[:25]
    return AlertDraft(
        type="MULE_NETWORK",
        severity="HIGH" if any(s["score"] >= 0.8 for s in top) else "MEDIUM",
        title=f"{len(suspects)} unreported {BANK_NAMES.get(bank, bank)} accounts linked to active mule networks",
        summary=("Accounts share device fingerprints or phone numbers with accounts already named in complaints. "
                 "Recommend enhanced monitoring and cash-withdrawal limits pending review."),
        payload={"accounts": top, "total": len(suspects),
                 "recommended_actions": {"bank": ["Enable enhanced due diligence / velocity limits on listed accounts",
                                                  "Re-verify KYC and device binding before allowing large cash withdrawals"]}},
        created_at=now,
        bank_code=bank,
        dedup_key=f"MN:{bank}:{day_key}",
    )
