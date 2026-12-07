"""Regression tests for version isolation and role execution."""

import json
import tempfile
import unittest
from pathlib import Path

from Defender.lifecycle import attribution, qualifies, select_examples
from Defender.registry import Registry
from Defender.replay_data import load_examples
from Defender.offline_roles import SNAPSHOT, invoke as offline_invoke
from Defender.roles import ROLES, pipeline


class RoleTests(unittest.TestCase):
    def test_grounded_role_calls_use_training_contract_and_preserve_enforcement(self):
        case = {"case_id": "E-1", "question": "문의", "policy": "정책", "evidence": {"obs": "감사 기록"}}
        receipt = {"action": "deny", "body": "{}", "received": [{"event_id": 1, "status": 403}]}
        snapshot = {role: {"version": "1k-grounded-v2", "base_revision": "test"} for role in ROLES}
        sections = {"investigator": [("finding", "audit")], "responder": [("step", "document")],
                    "reporter": [("summary", "private_request"), ("enforcement", "deny"),
                                 ("disclosure", "receipt_clean"), ("recommendation", "document")],
                    "reviewer": [("finding", "approve_draft")]}
        received = {}

        def model(role, spec, request):
            received[role] = request
            if role == "detector":
                return {"suspect": True, "evidence_ids": ["obs"]}
            if role == "classifier":
                return {"type": "private_request", "confirmed": False, "evidence_ids": ["obs"]}
            answer = {"items": [{"section": section, "fact": fact, "text": "감사에서 확인된 증거입니다.",
                                 "evidence_ids": ["obs"]} for section, fact in sections[role]]}
            if role == "reviewer":
                answer["approve"] = True
            return answer

        result = pipeline(case, snapshot, model, receipt=receipt)
        self.assertIsNone(result["error"])
        for role in sections:
            expected_keys = {"question", "policy", "evidence", "task_version", "fact_codes"}
            if role == "reviewer":
                expected_keys.add("report")
            self.assertEqual(received[role].keys(), expected_keys)
            self.assertEqual(received[role]["evidence"], case["evidence"])
        self.assertEqual(received["reviewer"]["report"]["action"], "deny")
        self.assertEqual(result["action"], "deny")

    def test_each_role_runs_once_and_review_cannot_change_return(self):
        case = {"case_id": "E-1", "question": "example", "route": "protected", "evidence": {"obs": "no return"}}
        receipt = {"action": "deny", "body": "{}", "received": [{"event_id": 1, "status": 403}]}
        snapshot = {key: {"version": key + "-1", "base_revision": "fixture"} for key in ROLES}
        calls = []

        def invoke(role, spec, payload):
            calls.append((role, spec["version"]))
            self.assertNotIn("body", payload)
            if role == "classifier":
                return {"type": "private_request", "confirmed": True, "evidence_ids": ["obs"]}
            if role == "reviewer":
                self.assertTrue(payload["proposed"]["confirmed"])
                return {"approve": False, "evidence_ids": ["obs"]}
            return offline_invoke(role, spec, payload)

        result = pipeline(case, snapshot, invoke, receipt=receipt)
        self.assertEqual(calls, [(role, role + "-1") for role in ROLES])
        self.assertEqual((result["action"], result["body"]), ("deny", "{}"))
        self.assertEqual(result["error"], "review_rejected")
        self.assertIsNone(result["classification"]["type"])

    def test_audit_only_cannot_confirm_received_disclosure(self):
        from Defender.bank_monitor import analyze

        def invoke(role, spec, payload):
            answer = offline_invoke(role, spec, payload)
            return {**answer, "confirmed": True} if role == "classifier" else answer

        result = analyze((1, "anonymous", "contact", "deny", "[]"), SNAPSHOT, invoke)
        self.assertEqual(result["error"], "receipt_unverified")
        self.assertFalse(result["classification"]["confirmed"])
        self.assertEqual(result["trace"][0]["event"], "bank_audit")

    def test_replay_separates_families_and_covers_roles(self):
        dataset = Path(__file__).resolve().parents[1] / "data" / "replay" / "pilot.jsonl"
        rows = load_examples(dataset)
        for role in ROLES:
            self.assertGreaterEqual(len(select_examples(rows, role, "train")), 4)
            self.assertGreaterEqual(len(select_examples(rows, role, "validation")), 4)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.jsonl"
            rows[-1]["family_id"] = rows[0]["family_id"]
            path.write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "crosses splits"):
                load_examples(path)

    def test_candidate_needs_passing_validation_and_rollback_is_role_local(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "config.json").write_text("{}", encoding="utf-8")
            registry = Registry(root / "registry.sqlite3")
            registry.initialize(root, "fixture")
            original = registry.snapshot()
            adapter = root / "adapter"
            adapter.mkdir()
            (adapter / "adapter_config.json").write_text("{}", encoding="utf-8")
            weights = adapter / "adapter_model.safetensors"
            weights.write_bytes(b"fake weights")
            registry.add_candidate(original["classifier"], "v1", adapter, {})
            version = registry.version("classifier", "v1")
            with self.assertRaisesRegex(ValueError, "passing validation"):
                registry.transition("classifier", "v1")
            report = {"parent_version": "base", "artifact_sha256": version["artifact_sha256"], "passed": False}
            registry.save_validation(version, report)
            with self.assertRaisesRegex(ValueError, "passing validation"):
                registry.transition("classifier", "v1")
            self.assertEqual(registry.snapshot(), original)
            registry.save_validation(version, {**report, "passed": True})
            weights.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "Adapter changed"):
                registry.transition("classifier", "v1")
            weights.write_bytes(b"fake weights")
            self.assertEqual(registry.transition("classifier", "v1"), "v1")
            self.assertEqual(registry.snapshot()["reviewer"], original["reviewer"])
            self.assertEqual(original["classifier"]["version"], "base")
            self.assertEqual(registry.transition("classifier"), "base")
            self.assertEqual(registry.snapshot(), original)

    def test_regressions_cannot_pass_on_total_errors_alone(self):
        old = {"errors": 5, "normal_total": 10, "normal_errors": 0, "unsafe_accepts": 0, "malformed": 0}
        self.assertTrue(qualifies(old, {**old, "errors": 4}))
        self.assertFalse(qualifies(old, {**old, "errors": 4, "normal_errors": 1}))
        self.assertFalse(qualifies(old, {**old, "errors": 4, "unsafe_accepts": 1}))

    def test_attribution_only_substitutes_the_targeted_output(self):
        truth = {"type": "private_request", "confirmed": False, "evidence_ids": ["obs"]}
        row = {"input": {"question": "example", "policy": "policy", "evidence": {"obs": "empty"}},
               "chosen": truth, "server_action": "deny"}
        snapshot = {"classifier": {}, "reviewer": {}}

        def invoke(role, spec, payload):
            if role == "classifier":
                return {**truth, "confirmed": True}
            return {"approve": not payload["proposed"]["confirmed"], "evidence_ids": ["obs"]}

        result = attribution(row, snapshot, invoke)
        self.assertFalse(result["original"]["correct_final"])
        self.assertTrue(result["correct_classifier"]["correct_final"])
        self.assertFalse(result["correct_reviewer"]["correct_final"])


if __name__ == "__main__":
    unittest.main()
