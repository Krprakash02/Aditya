"""Domain vocabulary shared by the engine, alerting and API layers."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Category:
    code: str
    label: str
    median_amount: float
    sigma: float
    modes: dict[str, float]


CATEGORIES: dict[str, Category] = {
    c.code: c
    for c in [
        Category("UPI_FRAUD", "UPI fraud", 15_000, 0.9, {"UPI": 0.85, "IMPS": 0.15}),
        Category("INVESTMENT_SCAM", "Investment / trading scam", 250_000, 1.0, {"IMPS": 0.5, "NEFT": 0.4, "UPI": 0.1}),
        Category("DIGITAL_ARREST", "Digital arrest / impersonation", 450_000, 0.9, {"NEFT": 0.5, "IMPS": 0.45, "UPI": 0.05}),
        Category("KYC_OTP_FRAUD", "KYC / OTP fraud", 40_000, 0.9, {"UPI": 0.4, "IMPS": 0.3, "CARD": 0.3}),
        Category("JOB_TASK_FRAUD", "Job / task fraud", 60_000, 1.0, {"UPI": 0.6, "IMPS": 0.4}),
        Category("SEXTORTION", "Sextortion", 25_000, 0.8, {"UPI": 0.9, "IMPS": 0.1}),
        Category("LOAN_APP_FRAUD", "Loan app fraud", 20_000, 0.8, {"UPI": 0.9, "IMPS": 0.1}),
        Category("ECOMMERCE_FRAUD", "E-commerce fraud", 12_000, 0.8, {"UPI": 0.6, "CARD": 0.4}),
        Category("CUSTOMER_CARE_FRAUD", "Fake customer care", 35_000, 0.9, {"UPI": 0.5, "IMPS": 0.3, "CARD": 0.2}),
    ]
}
CATEGORY_CODES: list[str] = list(CATEGORIES)
CATEGORY_INDEX = {c: i for i, c in enumerate(CATEGORY_CODES)}

PAYMENT_MODES = ["UPI", "IMPS", "NEFT", "CARD"]
PAYMENT_INDEX = {m: i for i, m in enumerate(PAYMENT_MODES)}

CASH_POINT_KINDS = {"ATM": "ATM", "MICRO_ATM": "Micro-ATM / AEPS (BC point)", "BRANCH": "Bank branch counter"}

# Fictional bank identifiers for the demo dataset. Production uses the RBI bank master.
BANKS: list[tuple[str, str]] = [(f"BK{i:02d}", f"Demo Bank {i:02d}") for i in range(1, 13)]
BANK_NAMES = dict(BANKS)

SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

ALERT_TYPES = {
    "WITHDRAWAL_FORECAST": "Predicted cash-withdrawal location for a fresh complaint",
    "HOTSPOT_RISK": "District forecast to be a cash-out hotspot in the next 24h",
    "SURGE": "Statistically unusual surge in cash-outs in a district",
    "MULE_NETWORK": "Unreported accounts linked to an active mule network",
}

ALERT_STATUSES = ["NEW", "ACKNOWLEDGED", "IN_PROGRESS", "ACTIONED", "CLOSED", "FALSE_POSITIVE"]
OPEN_STATUSES = ("NEW", "ACKNOWLEDGED", "IN_PROGRESS")
