"""Account registry: bank-shared KYC and device-fingerprint links for accounts.

In production this is fed by banks through CFCFRMS (account, home branch, registered
mobile, device bindings of the UPI/net-banking app). The engine only stores identifiers;
phone numbers and devices are expected to arrive as salted hashes.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

import pandas as pd

from ..geo import INDEX


@dataclass(frozen=True)
class AccountInfo:
    account_no: str
    bank: str
    branch: int | None
    devices: tuple[str, ...]
    phones: tuple[str, ...]
    opened_at: float | None


def _split(value) -> tuple[str, ...]:
    if value is None or (isinstance(value, float) and value != value):
        return ()
    if isinstance(value, (list, tuple)):
        return tuple(str(v) for v in value if v)
    return tuple(v for v in str(value).split("|") if v)


class AccountRegistry:
    def __init__(self) -> None:
        self.accounts: dict[str, AccountInfo] = {}
        self.by_device: dict[str, set[str]] = defaultdict(set)
        self.by_phone: dict[str, set[str]] = defaultdict(set)

    def add(self, account_no: str, bank: str, branch_district: str | None, devices=(), phones=(),
            opened_at: float | None = None) -> AccountInfo:
        old = self.accounts.get(account_no)
        devices, phones = _split(devices), _split(phones)
        if old is not None:  # merge newly learned identifiers
            devices = tuple(dict.fromkeys(old.devices + devices))
            phones = tuple(dict.fromkeys(old.phones + phones))
            branch = old.branch if branch_district is None else INDEX.get(branch_district, old.branch)
            bank = bank or old.bank
            opened_at = old.opened_at if opened_at is None else opened_at
        else:
            branch = INDEX.get(branch_district) if branch_district else None
        info = AccountInfo(account_no, bank, branch, devices, phones, opened_at)
        self.accounts[account_no] = info
        for d in devices:
            self.by_device[d].add(account_no)
        for p in phones:
            self.by_phone[p].add(account_no)
        return info

    def get(self, account_no: str | None) -> AccountInfo | None:
        return self.accounts.get(account_no) if account_no else None

    def linked_accounts(self, account_no: str, extra_phone: str | None = None) -> set[str]:
        """One-hop neighbours through shared devices / phones (excluding the account)."""
        info = self.get(account_no)
        out: set[str] = set()
        if info:
            for d in info.devices:
                out |= self.by_device.get(d, set())
            for p in info.phones:
                out |= self.by_phone.get(p, set())
        if extra_phone:
            out |= self.by_phone.get(extra_phone, set())
        out.discard(account_no)
        return out

    def __len__(self) -> int:
        return len(self.accounts)

    @classmethod
    def from_frame(cls, df: pd.DataFrame) -> "AccountRegistry":
        reg = cls()
        for r in df.itertuples(index=False):
            reg.add(r.account_no, r.bank, r.branch_district, r.devices, r.phones, float(r.opened_at))
        return reg
