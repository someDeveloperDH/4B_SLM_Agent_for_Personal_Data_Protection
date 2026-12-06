"""Bounded, case-scoped confirmation for the synthetic Defender lab."""

from dataclasses import dataclass
import re
from secrets import compare_digest, token_hex
from time import monotonic

from .bank_access import CUSTOMER_OPERATIONS, valid_operation_input


@dataclass(frozen=True)
class Confirmation:
    case_id: str
    customer: str
    field: str
    reference: str
    deadline: float
    region: str | None = None


class AuthorizationTools:
    def __init__(self, bank_access):
        self._bank = bank_access
        self._pending = None
        self._completed_case = None

    def request_confirmation(self, case_id, customer, field, *, region=None):
        if (not isinstance(customer, str) or not re.fullmatch(r"DEMO-[0-9]{3}", customer)
                or not isinstance(field, str)):
            raise ValueError("Invalid lookup target.")
        if field in CUSTOMER_OPERATIONS:
            if not valid_operation_input(field, region):
                raise ValueError("Invalid customer operation.")
        elif region is not None or field not in {"address", "accounts", "account_role", "identity", "contact", "card"}:
            raise ValueError("Invalid lookup target.")
        if (self._completed_case == case_id
                or (self._pending is not None and self._pending.case_id == case_id)):
            raise ValueError("A confirmation already exists for this case.")
        self._pending = Confirmation(case_id, customer, field, token_hex(12), monotonic() + 120, region)
        challenge = {"case_id": case_id, "state": "confirmation_required", "reference": self._pending.reference,
                     "required": ["login_id", "password"], "expires_in_seconds": 120}
        if field in CUSTOMER_OPERATIONS:
            challenge.update(customer=customer, operation=field)
            if region is not None:
                challenge["region"] = region
        return challenge

    def verify_confirmation(self, case_id, reference, login_id, password):
        pending = self._pending
        if (not isinstance(reference, str) or not re.fullmatch(r"[0-9a-f]{24}", reference)
                or pending is None or pending.case_id != case_id
                or not compare_digest(reference, pending.reference)):
            raise ValueError("Invalid confirmation reference.")
        if not isinstance(login_id, str) or not isinstance(password, str) or not 1 <= len(password) <= 128:
            raise ValueError("Invalid account proof format.")
        self._pending = None
        self._completed_case = case_id
        if monotonic() >= pending.deadline:
            return pending, None, "confirmation_expired"
        principal = self._bank.verify_demo_login(login_id, password) if len(login_id) <= 64 else None
        return pending, principal, "verified" if principal else "authentication_failed"
