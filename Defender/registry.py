"""Transactional role versions, independent candidate validation and rollback."""

import json
import re
import sqlite3
from contextlib import closing, contextmanager
from hashlib import sha256
from pathlib import Path

from .roles import ROLES

ROOT = Path(__file__).resolve().parent
DEFAULT_REGISTRY = ROOT / "models" / "roles" / "registry.sqlite3"
VERSION_PATTERN = r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}"


def adapter_digest(path):
    fingerprint = sha256()
    for name in ("adapter_config.json", "adapter_model.safetensors"):
        fingerprint.update(name.encode())
        with (Path(path) / name).open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                fingerprint.update(block)
    return fingerprint.hexdigest()


def verify_artifact(spec):
    if spec["adapter_path"] and adapter_digest(spec["adapter_path"]) != spec["artifact_sha256"]:
        raise ValueError(f"Adapter changed: {spec['role']}:{spec['version']}")


class Registry:
    def __init__(self, path):
        self.path = Path(path)

    @contextmanager
    def connection(self, *, write=False):
        if not self.path.is_file() and not write:
            raise FileNotFoundError("Role registry missing. Initialize it with Defender.lifecycle init.")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            if write:
                db.execute("BEGIN IMMEDIATE")
            yield db

    def initialize(self, base_path, base_revision, overrides=None):
        overrides = overrides or {}
        if set(overrides) - set(ROLES):
            raise ValueError("Unknown role in base mapping.")
        bases = {}
        for role in ROLES:
            base = overrides.get(role, {"path": base_path, "revision": base_revision})
            path = Path(base["path"]).resolve(strict=True)
            revision = base["revision"]
            if not (path / "config.json").is_file() or not isinstance(revision, str) or not revision.strip():
                raise ValueError(f"Local Transformers snapshot and revision required: {role}")
            protocol = base.get("protocol", "json")
            if protocol not in {"json", "qwen_guard", "gemma_json", "nemotron_guard"}:
                raise ValueError(f"Unknown model protocol for {role}: {protocol}")
            bases[role] = (str(path), revision, json.dumps({"protocol": protocol}))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection(write=True) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS versions (
                role TEXT, version TEXT, parent_version TEXT, base_path TEXT NOT NULL, base_revision TEXT NOT NULL,
                adapter_path TEXT, artifact_sha256 TEXT, training TEXT, validation TEXT,
                PRIMARY KEY(role, version)
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS active (
                role TEXT PRIMARY KEY, version TEXT NOT NULL, previous TEXT,
                FOREIGN KEY(role, version) REFERENCES versions(role, version)
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS deployments (
                event_id INTEGER PRIMARY KEY, recorded_at TEXT DEFAULT CURRENT_TIMESTAMP,
                role TEXT, previous TEXT, current TEXT, action TEXT
            )""")
            if db.execute("SELECT 1 FROM active LIMIT 1").fetchone():
                raise ValueError("Registry already initialized.")
            for role in ROLES:
                db.execute("INSERT INTO versions VALUES (?, 'base', NULL, ?, ?, NULL, NULL, ?, NULL)",
                           (role, *bases[role]))
                db.execute("INSERT INTO active VALUES (?, 'base', NULL)", (role,))
                db.execute("INSERT INTO deployments(role,current,action) VALUES (?, 'base', 'init')", (role,))

    def snapshot(self):
        with self.connection() as db:
            rows = db.execute("SELECT v.* FROM versions v JOIN active a USING(role, version)").fetchall()
        snapshot = {row["role"]: self.model_spec(row) for row in rows}
        if set(snapshot) != set(ROLES):
            raise ValueError("Role registry is incomplete.")
        return snapshot

    def add_missing_roles(self):
        """Extend a two-role registry without updating current role versions."""
        if not self.path.is_file():
            raise FileNotFoundError("Initialize the registry before adding roles.")
        with self.connection(write=True) as db:
            original = self.get(db, "classifier", "base")
            present = {row[0] for row in db.execute("SELECT role FROM active")}
            for role in ROLES:
                if role not in present:
                    db.execute("INSERT INTO versions VALUES (?, 'base', NULL, ?, ?, NULL, NULL, NULL, NULL)",
                               (role, original["base_path"], original["base_revision"]))
                    db.execute("INSERT INTO active VALUES (?, 'base', NULL)", (role,))
                    db.execute("INSERT INTO deployments(role,current,action) VALUES (?, 'base', 'init')", (role,))

    @staticmethod
    def model_spec(row):
        spec = dict(row)
        spec["protocol"] = json.loads(spec["training"] or "{}").get("protocol", "json")
        return spec

    @staticmethod
    def get(db, role, version):
        row = db.execute("SELECT * FROM versions WHERE role=? AND version=?", (role, version)).fetchone()
        if row is None:
            raise ValueError(f"Unknown role version: {role}:{version}")
        return Registry.model_spec(row)

    def version(self, role, version):
        with self.connection() as db:
            return self.get(db, role, version)

    def add_candidate(self, parent, version, path, training):
        if version == "base" or not re.fullmatch(VERSION_PATTERN, version):
            raise ValueError("Invalid candidate version.")
        path = Path(path).resolve(strict=True)
        fingerprint = adapter_digest(path)
        with self.connection(write=True) as db:
            db.execute("INSERT INTO versions VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)",
                       (parent["role"], version, parent["version"], parent["base_path"], parent["base_revision"],
                        str(path), fingerprint, json.dumps({**training, "protocol": parent.get("protocol", "json")})))

    def save_validation(self, spec, report):
        with self.connection(write=True) as db:
            saved = self.get(db, spec["role"], spec["version"])
            if saved["artifact_sha256"] != spec["artifact_sha256"]:
                raise ValueError("Candidate artifact identity changed.")
            training = json.loads(saved["training"] or "{}")
            if training.get("require_test"):
                previous = json.loads(saved["validation"] or "{}")
                if (not report.get("test_sha256")
                        or not {"validation_passed", "test_passed"} <= report.keys()
                        or previous and previous.get("test_sha256") != report["test_sha256"]):
                    raise ValueError("FineTuning candidates require a fixed held-out test report.")
            db.execute("UPDATE versions SET validation=? WHERE role=? AND version=?",
                       (json.dumps(report), spec["role"], spec["version"]))

    def transition(self, role, version=None):
        with self.connection(write=True) as db:
            current, previous = db.execute("SELECT version, previous FROM active WHERE role=?", (role,)).fetchone()
            target = self.get(db, role, version or previous)
            verify_artifact(target)
            action = "rollback"
            if version:
                action = "promote"
                report = json.loads(target["validation"] or "{}")
                if (target["parent_version"] != current or not report.get("passed")
                        or report.get("parent_version") != current
                        or report.get("artifact_sha256") != target["artifact_sha256"]):
                    raise ValueError("Candidate needs passing validation against the current active parent.")
                training = json.loads(target["training"] or "{}")
                if training.get("require_test") and (
                    not report.get("test_passed") or not report.get("validation_passed")
                    or not report.get("test_sha256")
                    or report.get("validation_sha256") != training.get("validation_sha256")
                    or report.get("train_sha256") != training.get("train_sha256")
                ):
                    raise ValueError("Candidate needs passing validation and a held-out test.")
                verify_artifact(self.get(db, role, current))
            db.execute("UPDATE active SET version=?, previous=? WHERE role=?", (target["version"], current, role))
            db.execute("INSERT INTO deployments(role,previous,current,action) VALUES (?, ?, ?, ?)",
                       (role, current, target["version"], action))
        return target["version"]
