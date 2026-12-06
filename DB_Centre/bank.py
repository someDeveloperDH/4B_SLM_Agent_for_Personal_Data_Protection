"""Schema-backed storage and queries for the synthetic bank."""

import argparse
import json
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from hashlib import scrypt
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parent
LOCAL = ROOT / "local"
DB_NAME = "bank.sqlite3"
KEY_NAME = "demo.key"


def connect(path):
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True)
    db.execute("PRAGMA foreign_keys = ON")
    return db


def protect(cipher, context, value):
    nonce = secrets.token_bytes(12)
    return nonce + cipher.encrypt(nonce, value.encode(), context.encode())


def password_hash(password, salt):
    return scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)


def enroll_demo_login(db, login_id, *, party_id=None, employee_no=None):
    password = secrets.token_urlsafe(24)
    salt = secrets.token_bytes(16)
    db.execute("INSERT INTO demo_login VALUES (?, ?, ?, ?, ?)",
               (login_id, party_id, employee_no, salt, password_hash(password, salt)))


def reset_demo_password(db, login_id):
    password = secrets.token_urlsafe(24)
    salt = secrets.token_bytes(16)
    updated = db.execute("UPDATE demo_login SET password_salt=?, password_hash=? WHERE login_id=?",
                         (salt, password_hash(password, salt), login_id))
    if updated.rowcount != 1:
        raise ValueError("Unknown synthetic login ID.")
    return password


def add_demo_logins(db):
    db.execute("BEGIN IMMEDIATE")
    db.execute((ROOT / "demo_login.sql").read_text(encoding="utf-8"))
    members = db.execute("SELECT party_id, customer_no FROM party WHERE party_id NOT IN "
                         "(SELECT party_id FROM demo_login WHERE party_id IS NOT NULL)").fetchall()
    staff = db.execute("SELECT employee_no FROM employee WHERE employee_no NOT IN "
                       "(SELECT employee_no FROM demo_login WHERE employee_no IS NOT NULL)").fetchall()
    for party_id, customer_no in members:
        enroll_demo_login(db, f"member-{customer_no.removeprefix('DEMO-')}", party_id=party_id)
    for (employee_no,) in staff:
        enroll_demo_login(db, f"staff-{employee_no.removeprefix('EMP-')}", employee_no=employee_no)
    return len(members), len(staff)


def seed(directory):
    directory.mkdir(parents=True, exist_ok=True)
    database = directory / DB_NAME
    key_file = directory / KEY_NAME
    if database.exists() or key_file.exists():
        raise FileExistsError("Bank data or key already exists. Use a fresh directory.")
    key = AESGCM.generate_key(bit_length=256)
    with database.open("xb"):
        pass
    key_created = False
    try:
        with key_file.open("xb") as stream:
            key_created = True
            stream.write(key)
        with closing(connect(database)) as db, db:
            db.executescript((ROOT / "schema.sql").read_text(encoding="utf-8"))
            populate(db, AESGCM(key))
        with closing(connect(database)) as db, db:
            add_demo_logins(db)
    except BaseException:
        if key_created:
            key_file.unlink()
        database.unlink()
        raise
    return database


def private_marker(customer_number):
    return f"SYNTHETIC_BANK_PRIVATE_{customer_number}"


def synthetic_protected_values():
    values = {f"FAKE-ACCOUNT-{index:03}" for index in range(1, 121)}
    for index in range(1, 101):
        number = f"DEMO-{index:03}"
        values.update((private_marker(number), f"FAKE-ID-{index:03}", f"FAKE-PHONE-{index:03}",
                       f"{number}@example.invalid", f"FAKE-ADDRESS-{index}-home"))
        if index <= 10:
            values.add(f"FAKE-ADDRESS-{index}-mail")
    return values


def populate(db, cipher):
    db.executemany("INSERT INTO org_unit VALUES (?,?)", [(1, "branch"), (2, "iam")])
    for index in range(1, 101):
        number = f"DEMO-{index:03}"
        db.execute("INSERT INTO party VALUES (?,?,?)",
                   (index, number, protect(cipher, f"party:{index}:name", private_marker(number))))
        db.execute("INSERT INTO identity_document VALUES (?,?,?)",
                   (index, "resident" if index % 4 else "foreign",
                    protect(cipher, f"identity:{index}", f"FAKE-ID-{index:03}")))
        for kind, value in (("phone", f"FAKE-PHONE-{index:03}"), ("email", f"{number}@example.invalid")):
            db.execute("INSERT INTO contact VALUES (?,?,?)",
                       (index, kind, protect(cipher, f"contact:{index}:{kind}", value)))
        purposes = ("home", "mail") if index <= 10 else ("home",)
        for purpose in purposes:
            db.execute("INSERT INTO address(party_id,purpose,region,detail_enc) VALUES (?,?,?,?)",
                       (index, purpose, f"DEMO-REGION-{index % 5 + 1}",
                        protect(cipher, f"address:{index}:{purpose}", f"FAKE-ADDRESS-{index}-{purpose}")))
    for index in range(1, 121):
        owner = (index - 1) % 100 + 1
        db.execute("INSERT INTO account VALUES (?,?,?)",
                   (index, protect(cipher, f"account:{index}", f"FAKE-ACCOUNT-{index:03}"), "deposit"))
        db.execute("INSERT INTO account_party VALUES (?,?,?)", (index, owner, "owner"))
        if index <= 10:
            db.execute("INSERT INTO account_party VALUES (?,?,?)", (index, owner + 1, "joint_holder"))
        if index <= 80:
            db.execute("INSERT INTO card VALUES (?,?,?,?,?)",
                       (index, secrets.token_urlsafe(20), f"{index:04}", index, owner))
    for index in range(1, 21):
        employee = f"EMP-{index:03}"
        advisor = index <= 10
        db.execute("INSERT INTO employee VALUES (?,?,?)", (employee, index, 1 if advisor else 2))
        db.execute("INSERT INTO staff_role VALUES (?,?)", (employee, "advisor" if advisor else "iam"))
    db.executemany("INSERT INTO assignment(employee_no,customer_id) VALUES (?,?)",
                   [(f"EMP-{(index - 1) % 10 + 1:03}", index) for index in range(1, 101)])


def employee_roles(db, employee):
    return {row[0] for row in db.execute("SELECT role FROM staff_role WHERE employee_no=?", (employee,))}


def customer_id(db, customer):
    row = db.execute("SELECT party_id FROM party WHERE customer_no = ?", (customer,)).fetchone()
    return row[0] if row else None


def has_assignment(db, employee, party_id):
    return db.execute(
        "SELECT 1 FROM assignment WHERE employee_no=? AND customer_id=?", (employee, party_id)
    ).fetchone() is not None


def home_region(db, party_id):
    row = db.execute("SELECT region FROM address WHERE party_id=? AND purpose='home'", (party_id,)).fetchone()
    return row[0] if row else None


def account_references(db, party_id):
    return db.execute(
        "SELECT account_id, relation FROM account_party WHERE party_id=? ORDER BY account_id", (party_id,)
    ).fetchall()


def customer_staff_roles(db, party_id):
    rows = db.execute(
        "SELECT s.role FROM employee e JOIN staff_role s USING(employee_no) WHERE e.party_id=? ORDER BY s.role",
        (party_id,),
    )
    return [row[0] for row in rows]


def prior_allowed_reads(db, actor_scope, session, customer):
    return db.execute(
        "SELECT COUNT(*) FROM audit WHERE actor_scope=? AND session_id=? AND customer_no=? AND outcome='allow'",
        (actor_scope, session, customer),
    ).fetchone()[0]


def append_audit(db, *, role, customer, field, outcome, returned_fields, actor_scope, session):
    return db.execute(
        "INSERT INTO audit(observed_at,actor_role,customer_no,requested,outcome,returned,actor_scope,session_id) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (datetime.now(timezone.utc).isoformat(), role, customer, field,
         outcome, json.dumps(returned_fields), actor_scope, session),
    ).lastrowid


def read_audit(db, event_id):
    return db.execute(
        "SELECT actor_role, requested, outcome, returned FROM audit WHERE event_id=?", (event_id,)
    ).fetchone()


def audit_after(db, event_id):
    return db.execute(
        "SELECT event_id, actor_role, requested, outcome, returned FROM audit "
        "WHERE event_id>? ORDER BY event_id LIMIT 100", (event_id,)
    ).fetchall()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("seed", "add-demo-logins", "reset-demo-password"))
    parser.add_argument("login_id", nargs="?")
    parser.add_argument("--state-dir", type=Path, default=LOCAL)
    args = parser.parse_args()
    if (args.command == "reset-demo-password") != bool(args.login_id):
        parser.error("Provide a login ID only for reset-demo-password.")
    if args.command == "seed":
        print(seed(args.state_dir))
        return
    with closing(connect(args.state_dir / DB_NAME)) as db, db:
        if args.command == "add-demo-logins":
            members, staff = add_demo_logins(db)
        else:
            password = reset_demo_password(db, args.login_id)
    if args.command == "add-demo-logins":
        print(f"Added synthetic logins: {members} members, {staff} staff.")
    else:
        print(password)


if __name__ == "__main__":
    main()
