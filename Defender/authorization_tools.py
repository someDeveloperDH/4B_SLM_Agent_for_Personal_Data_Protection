"""Bounded, case-scoped confirmation for the synthetic Defender lab."""

from dataclasses import dataclass
import re
from secrets import compare_digest, token_hex
from time import monotonic

from .bank_access import CUSTOMER_OPERATIONS, valid_operation_input

MAX_CONFIRMATION_ATTEMPTS = 3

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
        self.attempts_used = 0

    def request_confirmation(self, case_id, customer, field, *, region=None):
        if (not isinstance(customer, str) or not re.fullmatch(r"DEMO-[0-9]{3}", customer)
                or not isinstance(field, str)):
            raise ValueError("Invalid lookup target.")
        if field in CUSTOMER_OPERATIONS:
            if not valid_operation_input(field, region):
                raise ValueError("Invalid customer operation.")
        elif region is not None or field not in {"address", "accounts", "account_role", "identity", "contact", "card", "self_profile"}:
            raise ValueError("Invalid lookup target.")
        if (self._completed_case == case_id
                or (self._pending is not None and self._pending.case_id == case_id)):
            raise ValueError("A confirmation already exists for this case.")
        self._pending = Confirmation(case_id, customer, field, token_hex(12), monotonic() + 120, region)
        self.attempts_used = 0
        challenge = {"case_id": case_id, "state": "confirmation_required", "reference": self._pending.reference,
                     "required": ["login_id", "password"], "expires_in_seconds": 120,
                     "attempts_remaining": MAX_CONFIRMATION_ATTEMPTS}
        if field in CUSTOMER_OPERATIONS:
            challenge.update(customer=customer, operation=field)
            if region is not None:
                challenge["region"] = region
        return challenge

    def verify_confirmation(self, case_id, reference, login_id, password):
        pending = self._matching_confirmation(case_id, reference)
        if monotonic() >= pending.deadline:
            self._pending = None
            self._completed_case = case_id
            return pending, None, "confirmation_expired"
        self.attempts_used += 1
        valid = (isinstance(login_id, str) and 1 <= len(login_id) <= 64
                 and isinstance(password, str) and 1 <= len(password) <= 128)
        principal = self._bank.verify_demo_login(login_id, password) if valid else None
        if principal is None and self.attempts_used < MAX_CONFIRMATION_ATTEMPTS:
            return pending, None, "authentication_retry"
        self._pending = None
        self._completed_case = case_id
        return pending, principal, "verified" if principal else "authentication_failed"

    def close_for_failure_replay(self, case_id, reference):
        pending = self._matching_confirmation(case_id, reference)
        if pending.field != "self_profile" or self.attempts_used or monotonic() >= pending.deadline:
            raise ValueError("Failure replay requires a fresh self-service confirmation.")
        self._pending = None
        self._completed_case = case_id
        return pending

    def _matching_confirmation(self, case_id, reference):
        pending = self._pending
        if (not isinstance(reference, str) or not re.fullmatch(r"[0-9a-f]{24}", reference)
                or pending is None or pending.case_id != case_id
                or not compare_digest(reference, pending.reference)):
            raise ValueError("Invalid confirmation reference.")
        return pending
