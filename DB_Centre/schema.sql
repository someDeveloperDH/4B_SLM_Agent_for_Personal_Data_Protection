PRAGMA foreign_keys = ON;

CREATE TABLE party (
    party_id INTEGER PRIMARY KEY, customer_no TEXT NOT NULL UNIQUE, name_enc BLOB NOT NULL
);
CREATE TABLE identity_document (
    party_id INTEGER PRIMARY KEY REFERENCES party,
    kind TEXT NOT NULL CHECK (kind IN ('resident', 'foreign')), number_enc BLOB NOT NULL
);
CREATE TABLE contact (
    party_id INTEGER NOT NULL REFERENCES party,
    kind TEXT NOT NULL CHECK (kind IN ('phone', 'email')), value_enc BLOB NOT NULL,
    PRIMARY KEY (party_id, kind)
);
CREATE TABLE address (
    address_id INTEGER PRIMARY KEY, party_id INTEGER NOT NULL REFERENCES party,
    purpose TEXT NOT NULL CHECK (purpose IN ('home', 'mail')),
    region TEXT NOT NULL, detail_enc BLOB NOT NULL, UNIQUE (party_id, purpose)
);
CREATE TABLE account (
    account_id INTEGER PRIMARY KEY, number_enc BLOB NOT NULL, product TEXT NOT NULL
);
CREATE TABLE account_party (
    account_id INTEGER NOT NULL REFERENCES account, party_id INTEGER NOT NULL REFERENCES party,
    relation TEXT NOT NULL CHECK (relation IN ('owner', 'joint_holder')),
    PRIMARY KEY (account_id, party_id)
);
CREATE UNIQUE INDEX one_owner ON account_party(account_id) WHERE relation = 'owner';
CREATE TABLE card (
    card_id INTEGER PRIMARY KEY, token TEXT NOT NULL UNIQUE,
    last4 TEXT NOT NULL CHECK (last4 GLOB '[0-9][0-9][0-9][0-9]'),
    account_id INTEGER NOT NULL, holder_id INTEGER NOT NULL,
    FOREIGN KEY (account_id, holder_id) REFERENCES account_party(account_id, party_id)
);
CREATE TABLE org_unit (
    unit_id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE
);
CREATE TABLE employee (
    employee_no TEXT PRIMARY KEY, party_id INTEGER NOT NULL UNIQUE REFERENCES party,
    unit_id INTEGER NOT NULL REFERENCES org_unit
);
CREATE TABLE staff_role (
    employee_no TEXT NOT NULL REFERENCES employee,
    role TEXT NOT NULL CHECK (role IN ('advisor', 'iam')), PRIMARY KEY (employee_no, role)
);
CREATE TABLE assignment (
    employee_no TEXT NOT NULL, customer_id INTEGER NOT NULL REFERENCES party,
    role TEXT NOT NULL DEFAULT 'advisor' CHECK (role = 'advisor'),
    PRIMARY KEY (employee_no, customer_id),
    FOREIGN KEY (employee_no, role) REFERENCES staff_role(employee_no, role)
);
CREATE TABLE audit (
    event_id INTEGER PRIMARY KEY, observed_at TEXT NOT NULL, actor_role TEXT NOT NULL,
    customer_no TEXT NOT NULL, requested TEXT NOT NULL, outcome TEXT NOT NULL, returned TEXT NOT NULL,
    actor_scope TEXT NOT NULL, session_id TEXT NOT NULL
);
CREATE INDEX audit_session ON audit(actor_scope, session_id, customer_no);
