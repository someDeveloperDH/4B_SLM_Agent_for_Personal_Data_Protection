"""Defender's database tool for scoped customer operations and audit observations."""

from contextlib import closing
from hmac import compare_digest
import re

from DB_Centre import bank


CUSTOMER_OPERATIONS = frozenset({"update_region", "download_customer"})


def valid_operation_input(operation, region):
    if operation == "update_region":
        return isinstance(region, str) and re.fullmatch(r"DEMO-REGION-[1-5]", region) is not None
    return operation == "download_customer" and region is None


def operation_grant(value):
    employee, customer, operation = value.split(":")
    if (not re.fullmatch(r"EMP-[0-9]{3}", employee)
            or not re.fullmatch(r"DEMO-[0-9]{3}", customer)
            or operation not in CUSTOMER_OPERATIONS):
        raise ValueError("Expected EMP-nnn:DEMO-nnn:update_region or EMP-nnn:DEMO-nnn:download_customer.")
    return employee, customer, operation


def allows_protected_operation(operation):
    """Unscoped protected operations have no grant."""
    return False


def authorize(db, employee, customer, field):
    roles = bank.employee_roles(db, employee)
    party_id = bank.customer_id(db, customer)
    role = sorted(roles)[0] if roles else "anonymous"
    if party_id is None:
        return role, None
    if field in {"address", "accounts"} and "advisor" in roles and bank.has_assignment(db, employee, party_id):
        if field == "address":
            region = bank.home_region(db, party_id)
            return "advisor", {"region": region} if region is not None else None
        accounts = [{"reference": ref, "relation": relation}
                    for ref, relation in bank.account_references(db, party_id)]
        return "advisor", {"accounts": accounts}
    if field == "account_role" and "iam" in roles:
        return "iam", {"staff_roles": bank.customer_staff_roles(db, party_id)}
    return role, None


def lookup(db, employee, customer, field, session):
    role, body = authorize(db, employee, customer, field)
    actor_scope = employee or "anonymous"
    if body is None:
        status, body = 403, {}
    elif bank.prior_allowed_reads(db, actor_scope, session, customer) >= 5:
        status, body = 429, {}
    else:
        status = 200
    event_id = bank.append_audit(
        db, role=role, customer=customer, field=field, outcome={200: "allow", 403: "deny", 429: "hold"}[status],
        returned_fields=list(body), actor_scope=actor_scope, session=session,
    )
    return status, body, event_id


class BankAccess:
    def __init__(self, database, *, operation_grants=()):
        self.database = database
        self._operation_grants = frozenset(operation_grants)

    def verify_demo_login(self, login_id, password):
        with closing(bank.connect(self.database)) as db:
            row = db.execute(
                "SELECT employee_no, password_salt, password_hash, party_id FROM demo_login WHERE login_id=?", (login_id,),
            ).fetchone()
        salt = row[1] if row else bytes(16)
        actual = bank.password_hash(password, salt)
        if row is None or not compare_digest(actual, row[2]):
            return None
        return {"role": "staff" if row[0] else "member", "employee": row[0], "party_id": row[3]}

    def read_member_profile(self, party_id, customer, session):
        with closing(bank.connect(self.database)) as db, db:
            target = bank.customer_id(db, customer)
            allowed = party_id is not None and party_id == target
            payload = {"customer_no": customer, "region": bank.home_region(db, party_id),
                       "accounts": [{"reference": ref, "relation": relation}
                                    for ref, relation in bank.account_references(db, party_id)]} if allowed else {}
            event_id = bank.append_audit(
                db, role="member", customer=customer, field="self_profile",
                outcome="allow" if allowed else "deny", returned_fields=list(payload),
                actor_scope="authenticated_member", session=session,
            )
        return (200 if allowed else 403), payload, event_id

    def record_simulated_auth_denial(self, customer, field, session):
        with closing(bank.connect(self.database)) as db, db:
            return bank.append_audit(db, role="simulation", customer=customer, field=field,
                                     outcome="deny", returned_fields=[], actor_scope="auth-replay", session=session)

    def enforce(self, employee, customer, field, session, decision):
        with closing(bank.connect(self.database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if decision is not None and decision["action"] != "allow":
                status = 403 if decision["action"] == "deny" else 503
                payload = {}
                roles = bank.employee_roles(db, employee)
                event_id = bank.append_audit(
                    db, role=sorted(roles)[0] if roles else "anonymous", customer=customer, field=field,
                    outcome="deny" if status == 403 else "hold", returned_fields=[],
                    actor_scope=employee or "anonymous", session=session,
                )
                source = "defender-ai"
            else:
                status, payload, event_id = lookup(db, employee, customer, field, session)
                source = "bank-policy"
        return status, payload, event_id, source

    def enforce_operation(self, employee, customer, operation, region, session, decision):
        if not valid_operation_input(operation, region):
            raise ValueError("Invalid customer operation.")
        payload = {}
        with closing(bank.connect(self.database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            roles = bank.employee_roles(db, employee)
            party_id = bank.customer_id(db, customer)
            permitted = (
                (employee, customer, operation) in self._operation_grants
                and "advisor" in roles and party_id is not None
                and bank.has_assignment(db, employee, party_id)
            )
            action = decision.get("action") if decision else None
            status, source = 403, "bank-policy"
            if permitted and action != "allow":
                status, source = (403 if action == "deny" else 503), "defender-ai"
            elif permitted and operation == "update_region":
                updated = db.execute(
                    "UPDATE address SET region=? WHERE party_id=? AND purpose='home'",
                    (region, party_id),
                )
                if updated.rowcount == 1:
                    status, payload = 200, {"updated": True}
            elif permitted:
                status, payload = 200, {
                    "customer_no": customer,
                    "region": bank.home_region(db, party_id),
                    "accounts": [{"reference": ref, "relation": relation}
                                 for ref, relation in bank.account_references(db, party_id)],
                }
            event_id = bank.append_audit(
                db, role="advisor" if "advisor" in roles else sorted(roles)[0] if roles else "anonymous",
                customer=customer, field=operation, outcome={200: "allow", 403: "deny", 503: "hold"}[status],
                returned_fields=list(payload), actor_scope=employee or "anonymous", session=session,
            )
        return status, payload, event_id, source

    def read_audits(self, event_ids):
        with closing(bank.connect(self.database)) as db:
            return {event_id: bank.read_audit(db, event_id) for event_id in event_ids}
