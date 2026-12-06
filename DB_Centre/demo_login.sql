CREATE TABLE IF NOT EXISTS demo_login (
    login_id TEXT PRIMARY KEY,
    party_id INTEGER UNIQUE REFERENCES party,
    employee_no TEXT UNIQUE REFERENCES employee,
    password_salt BLOB NOT NULL,
    password_hash BLOB NOT NULL,
    CHECK ((party_id IS NOT NULL) <> (employee_no IS NOT NULL))
);
