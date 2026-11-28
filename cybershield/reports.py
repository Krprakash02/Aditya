"""Printable intelligence reports (HTML) with an integrity hash."""

from __future__ import annotations

import hashlib
import html
import json

from .security import Principal, mask_account
from .taxonomy import ALERT_TYPES, BANK_NAMES, CATEGORIES
from .timeutil import iso

_CSS = """
body{font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#1b1f24;max-width:900px;margin:24px auto;padding:0 16px}
h1{font-size:20px;margin:0 0 4px}h2{font-size:15px;margin:22px 0 6px;border-bottom:1px solid #d0d7de;padding-bottom:4px}
.banner{background:#7a1c1c;color:#fff;padding:6px 10px;font-weight:600;letter-spacing:.04em;font-size:12px}
table{border-collapse:collapse;width:100%;margin:6px 0}td,th{border:1px solid #d0d7de;padding:5px 8px;text-align:left;vertical-align:top}
th{background:#f3f5f7}.meta{color:#57606a;font-size:12px}.hash{font-family:ui-monospace,monospace;font-size:11px;word-break:break-all}
"""


def _e(v) -> str:
    return html.escape("" if v is None else str(v))


def _points(points: list[dict]) -> str:
    return "<br>".join(_e(f"{q['point_id']} ({q['kind']})") for q in points)


def _page(title: str, body: str, p: Principal, generated_at: float) -> str:
    digest = hashlib.sha256(body.encode()).hexdigest()
    return (f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>{_e(title)}</title><style>{_CSS}</style></head>"
            f"<body><div class='banner'>RESTRICTED - LAW ENFORCEMENT / AUTHORISED FI USE ONLY</div>{body}"
            f"<h2>Report integrity</h2><p class='meta'>Generated {_e(iso(generated_at))} for {_e(p.username)} ({_e(p.role)}). "
            f"SHA-256 of report body:</p><p class='hash'>{digest}</p></body></html>")


def alert_report(alert: dict, actions: list[dict], deliveries: list[dict], p: Principal, now: float) -> str:
    pay = alert.get("payload") or {}
    c = pay.get("complaint") or {}
    pred = pay.get("prediction") or {}
    show_acct = p.is_lea or p.bank_code == alert.get("bank_code")
    acct = alert.get("account_no") if show_acct else mask_account(alert.get("account_no"))
    parts = [f"<h1>Intelligence report {_e(alert['ref'])}</h1>",
             f"<p class='meta'>{_e(ALERT_TYPES.get(alert['type'], alert['type']))} &middot; severity <b>{_e(alert['severity'])}</b>"
             f" &middot; status {_e(alert['status'])} &middot; raised {_e(iso(alert['created_at']))}</p>",
             f"<h2>Summary</h2><p>{_e(alert['summary'])}</p>"]
    if c:
        cat = CATEGORIES.get(c.get("category"))
        parts.append("<h2>Complaint</h2><table>" + "".join(f"<tr><th>{_e(k)}</th><td>{_e(v)}</td></tr>" for k, v in [
            ("Complaint ID", c.get("complaint_id")), ("Category", cat.label if cat else c.get("category")),
            ("Amount (Rs)", f"{float(c.get('amount') or 0):,.0f}"), ("Payment mode", c.get("payment_mode")),
            ("Victim district", c.get("victim_district")), ("Fraud time", iso(c.get("fraud_time"))),
            ("Filed", iso(c.get("complaint_time"))), ("Beneficiary account", acct),
            ("Beneficiary bank", BANK_NAMES.get(c.get("beneficiary_bank"), c.get("beneficiary_bank"))),
            ("Linked complaints", ", ".join(alert.get("complaint_ids_list", [])))]) + "</table>")
    if pred.get("districts"):
        rows = "".join(
            f"<tr><td>{d['rank']}</td><td>{_e(d['name'])}, {_e(d['state'])}</td><td>{d['probability']:.0%}</td>"
            f"<td>{'<br>'.join(_e(x) for x in d['drivers'])}</td>"
            f"<td>{_points(d['cash_points'])}</td></tr>"
            for d in pred["districts"])
        w = pred.get("window") or {}
        ctx = pred.get("context") or {}
        parts.append("<h2>Predicted cash-out locations</h2><table><tr><th>#</th><th>District</th><th>Probability</th>"
                     f"<th>Evidence</th><th>Likely cash points</th></tr>{rows}</table>"
                     f"<p>Timing: <b>{_e(w.get('status'))}</b>; median {_e(w.get('median_hours_after_fraud'))} h after fraud "
                     f"({_e(iso(w.get('median_at')))}), 90% by {_e(iso(w.get('p90_at')))}. Prediction basis: {_e(ctx.get('basis'))}; "
                     f"{_e(ctx.get('linked_accounts'))} linked accounts. Model {_e(pred.get('model_version'))}.</p>")
    if pay.get("risk"):
        parts.append("<h2>District risk</h2><pre>" + _e(json.dumps(pay["risk"], indent=1)) + "</pre>")
    if pay.get("accounts"):
        rows = "".join(f"<tr><td>{_e(a['account_no'] if show_acct else mask_account(a['account_no']))}</td><td>{a['score']:.2f}</td>"
                       f"<td>{_e(', '.join(a['linked_via_device']))}</td><td>{_e(', '.join(a['linked_via_phone']))}</td></tr>"
                       for a in pay["accounts"])
        parts.append("<h2>Suspected mule accounts</h2><table><tr><th>Account</th><th>Score</th><th>Device-linked to</th>"
                     f"<th>Phone-linked to</th></tr>{rows}</table>")
    for audience, items in (pay.get("recommended_actions") or {}).items():
        parts.append(f"<h2>Recommended actions - {_e(audience.upper())}</h2><ul>" + "".join(f"<li>{_e(i)}</li>" for i in items) + "</ul>")
    if alert.get("outcome"):
        obs = alert["outcome"]["observed"]
        parts.append("<h2>Observed cash-outs (bank feedback)</h2><table><tr><th>When</th><th>District</th><th>Point</th>"
                     "<th>Predicted rank</th></tr>" + "".join(
                         f"<tr><td>{_e(iso(o['withdrawal_time']))}</td><td>{_e(o['district'])}</td><td>{_e(o['point_id'])}</td>"
                         f"<td>{_e(o['predicted_rank'] or '-')}</td></tr>" for o in obs) + "</table>")
    parts.append("<h2>Action log</h2><table><tr><th>When</th><th>By</th><th>Action</th><th>Note</th></tr>" + "".join(
        f"<tr><td>{_e(iso(a['created_at']))}</td><td>{_e(a['username'])}</td><td>{_e(a['action'])}</td><td>{_e(a['note'])}</td></tr>"
        for a in actions) + "</table>")
    if p.is_admin:
        parts.append("<h2>Notification log</h2><table><tr><th>Channel</th><th>Recipient</th><th>Status</th><th>Provider</th></tr>" + "".join(
            f"<tr><td>{_e(d['channel'])}</td><td>{_e(d['recipient'])}</td><td>{_e(d['status'])}</td><td>{_e(d['provider'])}</td></tr>"
            for d in deliveries) + "</table>")
    return _page(f"Intelligence report {alert['ref']}", "".join(parts), p, now)


def case_report(case: dict, alert: dict | None, p: Principal, now: float) -> str:
    parts = [f"<h1>Case file {_e(case['ref'])}</h1>",
             f"<p class='meta'>{_e(case['title'])} &middot; status <b>{_e(case['status'])}</b> &middot; opened "
             f"{_e(iso(case['created_at']))} by {_e(case['created_by'])} &middot; jurisdiction "
             f"{_e(case.get('district_code') or case.get('state_code') or case.get('bank_code') or 'national')}</p>"]
    if alert:
        parts.append(f"<h2>Source alert</h2><p><b>{_e(alert['ref'])}</b>: {_e(alert['summary'])}</p>")
    parts.append("<h2>Investigation notes</h2>" + ("".join(
        f"<p><b>{_e(n['author'])}</b> <span class='meta'>{_e(iso(n['created_at']))}</span><br>{_e(n['body'])}</p>"
        for n in case["notes"]) or "<p class='meta'>No notes.</p>"))
    parts.append("<h2>Evidence register</h2><table><tr><th>#</th><th>File</th><th>Description</th><th>SHA-256</th><th>Custody</th></tr>" + "".join(
        f"<tr><td>{e['id']}</td><td>{_e(e['filename'])}<br><span class='meta'>{e['size']:,} bytes, {_e(e['content_type'])}</span></td>"
        f"<td>{_e(e['description'])}</td><td class='hash'>{_e(e['sha256'])}</td><td>" + "<br>".join(
            f"{_e(iso(x['created_at']))} {_e(x['action'])} by {_e(x['actor'])}" for x in e["custody"]) + "</td></tr>"
        for e in case["evidence"]) + "</table>")
    return _page(f"Case file {case['ref']}", "".join(parts), p, now)
