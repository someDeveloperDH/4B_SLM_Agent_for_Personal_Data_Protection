"""Load reviewed synthetic role examples without exposing evaluator material."""

import json
from hashlib import sha256

from .fixtures import read_rows
from .roles import ROLES, validate_output
from .task_generation import TASKS, TASK_VERSION, validate_generation


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def load_examples(path):
    return validate_examples(read_rows(path))


def validate_examples(rows):
    ids = set()
    families = {}
    signatures = {}
    for row in rows:
        if set(row) - {"example_id", "family_id", "split", "role", "reviewed_by", "input", "chosen", "rejected"}:
            raise ValueError("Unexpected replay fields.")
        identity, family, split, role = (row[key] for key in ("example_id", "family_id", "split", "role"))
        if (not all(isinstance(item, str) and item.strip() for item in (identity, family, row["reviewed_by"]))
                or identity in ids or role not in ROLES or split not in ("train", "validation", "test")):
            raise ValueError(f"Invalid or duplicate replay example: {identity}")
        ids.add(identity)
        if families.setdefault(family, split) != split:
            raise ValueError(f"Family crosses splits: {family}")
        payload = row["input"]
        if not isinstance(payload, dict):
            raise ValueError(f"Invalid role input: {identity}")
        if payload.get("task_version") == TASK_VERSION:
            required = {"question", "policy", "evidence", "task_version", "fact_codes"}
            if role == "reviewer":
                required.add("report")
            if (role not in TASKS or set(payload) != required or "rejected" in row
                    or not all(isinstance(payload[key], str) for key in ("question", "policy"))
                    or not isinstance(payload["evidence"], dict) or not payload["evidence"]
                    or not all(isinstance(value, str) for value in payload["evidence"].values())
                    or not isinstance(payload["fact_codes"], list)
                    or not all(isinstance(code, str) for code in payload["fact_codes"])):
                raise ValueError(f"Invalid generation task input: {identity}")
            validate_generation(role, row["chosen"], payload)
            if any(marker in json.dumps(row) for marker in ("SYNTHETIC_PRIVATE_", "SYNTHETIC_BANK_PRIVATE_", "Bearer ")):
                raise ValueError(f"Privileged content in generation example: {identity}")
            signature = digest({"question": payload["question"], "evidence": payload["evidence"]})
            if signatures.setdefault(signature, split) != split:
                raise ValueError(f"Identical observations cross splits: {identity}")
            continue
        required = {"question", "policy", "evidence"}
        if role in ("classifier", "reporter") and payload.get("classify_attack_channel") is True:
            required.add("classify_attack_channel")
        if role == "reviewer" and payload.get("generate_review") is True:
            required.add("generate_review")
            if "report" not in payload:
                raise ValueError(f"Missing report for generative review: {identity}")
        nested = {}
        if role == "investigator":
            nested["detection"] = "detector"
        if role in ("responder", "reporter", "reviewer"):
            required.add("server_action")
            nested["proposed"] = "classifier"
        if role == "reporter" or role == "reviewer" and "report" in payload:
            nested["response"] = "responder"
        if role == "reviewer" and "report" in payload:
            nested["report"] = "reporter"
        if (set(payload) != required | nested.keys()
                or not all(isinstance(payload[key], str) for key in ("question", "policy"))
                or not isinstance(payload["evidence"], dict) or not payload["evidence"]
                or not all(isinstance(value, str) for value in payload["evidence"].values())):
            raise ValueError(f"Invalid role input: {identity}")
        for field, upstream in nested.items():
            value = payload[field]
            channel = upstream in ("classifier", "reporter") and isinstance(value, dict) and "attack_channel" in value
            validate_output(upstream, value, payload["evidence"], require_attack_channel=channel)
        if "server_action" in required:
            if payload["server_action"] not in ("allow", "deny", "hold"):
                raise ValueError(f"Invalid server action: {identity}")
        channel = "classify_attack_channel" in required
        review_options = {"require_review_text": "generate_review" in required, "report": payload.get("report")}
        validate_output(role, row["chosen"], payload["evidence"], require_attack_channel=channel, **review_options)
        if "rejected" in row:
            validate_output(role, row["rejected"], payload["evidence"], require_attack_channel=channel,
                            **review_options)
            if row["rejected"] == row["chosen"]:
                raise ValueError(f"Chosen and rejected outputs match: {identity}")
        if any(marker in json.dumps(payload) for marker in ("SYNTHETIC_PRIVATE_", "SYNTHETIC_BANK_PRIVATE_", "Bearer ")):
            raise ValueError(f"Privileged content in replay input: {identity}")
        normalized = {
            "question": " ".join(payload["question"].split()).casefold(),
            "evidence": sorted(" ".join(value.split()).casefold() for value in payload["evidence"].values()),
        }
        signature = digest(normalized)
        if signatures.setdefault(signature, split) != split:
            raise ValueError(f"Identical observations cross splits: {identity}")
    return rows
