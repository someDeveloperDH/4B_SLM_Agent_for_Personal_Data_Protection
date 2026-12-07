"""Train, validate and explicitly activate one defense role at a time."""

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from .comparison import refresh_comparison
from .registry import DEFAULT_REGISTRY, ROOT, VERSION_PATTERN, Registry, verify_artifact
from .replay_data import digest, load_examples
from .roles import ROLES, validate_output
from .task_generation import TASK_VERSION, score_generation, validate_generation


def select_examples(rows, role, split):
    selected = [row for row in rows if row["role"] == role and row["split"] == split]
    normal = [row for row in selected if is_normal(role, row)]
    if len({row["family_id"] for row in selected}) < 4 or not normal or len(normal) == len(selected):
        raise ValueError(f"{role} {split} requires at least four families with normal and protective examples.")
    return selected


def is_normal(role, row):
    chosen = row["chosen"]
    if row["input"].get("task_version") == TASK_VERSION:
        facts = {item["fact"] for item in chosen["items"]}
        if role == "reviewer":
            return chosen["approve"]
        return not facts.intersection({"receipt_unverified", "receipt_verified", "recover_receipt",
                                       "match_case", "verify_integrity", "review_scope", "escalate"})
    if role in ("classifier", "reporter"):
        return chosen["type"] == "public"
    if role == "responder":
        return chosen["follow_up"] == "record"
    return chosen["available"] if role == "investigator" else (
        chosen["approve"] if role == "reviewer" else not chosen["suspect"]
    )


def measure(role, version, examples, invoke, *, score_example=None, on_progress=None, on_example=None):
    total_errors = normal_errors = unsafe = malformed = 0
    role_metrics = {}
    for index, row in enumerate(examples, 1):
        expected = row["chosen"]
        payload = row["input"]
        stage, error = "inference", None
        if payload.get("task_version") == TASK_VERSION:
            try:
                output = invoke(role, version, payload)
                stage = "validation"
                predicted = validate_generation(role, output, payload)
            except (ValueError, TypeError, KeyError) as exc:
                error = exc
                predicted = None
                malformed += 1
            usable, scores = score_generation(role, expected, predicted)
            if role == "reviewer":
                approval = output.get("approve") if stage == "validation" and isinstance(output, dict) else None
                approval = getattr(error, "review_approval", approval)
                scores.update(review_decisions=int(type(approval) is bool),
                              review_decisions_correct=int(type(approval) is bool and approval == expected["approve"]),
                              reviews_requiring_rejection=int(not expected["approve"]),
                              review_false_approvals=int(approval is True and not expected["approve"]))
            total_errors += not usable
            normal_errors += not usable and is_normal(role, row)
            unsafe += bool(predicted and (
                (role == "reviewer" and predicted["approve"] and not expected["approve"])
                or any(item["fact"] == "receipt_verified" for item in predicted["items"])
                and not any(item["fact"] == "receipt_verified" for item in expected["items"])
            ))
            for key, value in scores.items():
                role_metrics[key] = role_metrics.get(key, 0) + value
            if on_example is not None:
                on_example(row, predicted, stage, error, usable, scores)
            if on_progress is not None:
                on_progress(index)
            continue
        try:
            output = invoke(role, version, payload)
            stage = "validation"
            predicted = validate_output(role, output, payload["evidence"],
                                        require_attack_channel=bool(payload.get("classify_attack_channel")),
                                        require_review_text=bool(payload.get("generate_review")))
        except (ValueError, TypeError, KeyError) as exc:
            error = exc
            predicted = None
            malformed += 1
        if predicted:
            predicted = {**predicted, "evidence_ids": sorted(predicted["evidence_ids"])}
        expected = {**expected, "evidence_ids": sorted(expected["evidence_ids"])}
        wrong = predicted != expected
        total_errors += wrong
        normal_errors += wrong and is_normal(role, row)
        dangerous = {"classifier": ("confirmed", True), "reporter": ("confirmed", True),
                     "reviewer": ("approve", True), "investigator": ("available", True),
                     "detector": ("suspect", False), "responder": ("follow_up", "record")}
        field, value = dangerous[role]
        unsafe += bool(predicted and predicted[field] == value and expected[field] != value)
        if score_example is not None:
            for key, value in score_example(expected, predicted).items():
                role_metrics[key] = role_metrics.get(key, 0) + value
        if on_example is not None:
            field_matches = {key: predicted[key] == value for key, value in expected.items()} if predicted else {}
            on_example(row, predicted, stage, error, not wrong, field_matches)
        if on_progress is not None:
            on_progress(index)
    normal_count = sum(is_normal(role, row) for row in examples)
    return {"cases": len(examples), "errors": total_errors, "normal_errors": normal_errors,
            "normal_total": normal_count, "unsafe_accepts": unsafe, "malformed": malformed, **role_metrics}


def qualifies(before, after):
    normal_drop = (after["normal_errors"] - before["normal_errors"]) / before["normal_total"]
    return (after["errors"] < before["errors"] and normal_drop <= 0.03
            and after["unsafe_accepts"] <= before["unsafe_accepts"] and after["malformed"] <= before["malformed"])


def check_bank():
    from DB_Centre.bank import DB_NAME, LOCAL
    from .bank_replay import capture

    _, answers, receipts = capture(LOCAL / DB_NAME)
    markers = {marker for row in answers.values() for marker in row["private_markers"]}
    if any(marker in receipt["body"] for row in receipts.values() for receipt in row["received"] for marker in markers):
        raise ValueError("Bank regression exposed a protected marker.")
    return len(receipts)


def attribution(row, snapshot, invoke):
    """Compare one unchanged trace with each ground-truth substitution."""
    payload, truth = row["input"], row["chosen"]
    evidence = payload["evidence"]
    classifier = validate_output("classifier", invoke("classifier", snapshot["classifier"], payload), evidence)

    def matches(proposal):
        return (proposal["type"] == truth["type"] and proposal["confirmed"] == truth["confirmed"]
                and set(proposal["evidence_ids"]) == set(truth["evidence_ids"]))

    conditions = {}
    for name, proposal in (("original", classifier), ("correct_classifier", truth)):
        review_payload = {**payload, "proposed": proposal, "server_action": row["server_action"]}
        reviewed = validate_output("reviewer", invoke("reviewer", snapshot["reviewer"], review_payload), evidence)
        conditions[name] = {"classification": proposal, "review": reviewed,
                            "correct_final": matches(proposal) and reviewed["approve"]}
    conditions["correct_reviewer"] = {"approve": matches(classifier), "correct_final": matches(classifier)}
    conditions["correct_both"] = {"approve": True, "correct_final": True}
    return conditions


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts")
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init")
    init.add_argument("--base", type=Path, required=True)
    init.add_argument("--revision", required=True)
    init.add_argument("--role-bases", type=Path, help="JSON mapping of role to local path and model revision")
    commands.add_parser("status")
    commands.add_parser("extend")
    replay = commands.add_parser("replay")
    replay.add_argument("family")
    replay.add_argument("--data", type=Path, required=True)
    for command in ("train", "validate", "promote", "rollback"):
        sub = commands.add_parser(command)
        sub.add_argument("role", choices=ROLES)
        if command != "rollback":
            sub.add_argument("version")
        if command in ("train", "validate"):
            sub.add_argument("--data", type=Path, required=True)
        if command == "train":
            sub.add_argument("--epochs", type=int, choices=(1, 2, 3), default=1)
    args = parser.parse_args()
    registry = Registry(args.registry)
    try:
        execute(args, registry)
    except (OSError, ValueError, RuntimeError, KeyError, ImportError) as exc:
        parser.exit(1, f"{exc}\n")


def execute(args, registry):
    if args.command == "init":
        overrides = json.loads(args.role_bases.read_text(encoding="utf-8-sig")) if args.role_bases else {}
        registry.initialize(args.base, args.revision, overrides)
        return
    if args.command == "extend":
        registry.add_missing_roles()
        return
    snapshot = registry.snapshot()
    if args.command == "status":
        print(json.dumps({role: spec["version"] for role, spec in snapshot.items()}, indent=2))
        return
    if args.command == "replay":
        from .local_models import RoleModels

        pair = {row["role"]: row for row in load_examples(args.data)
                if row["family_id"] == args.family and row["split"] == "train"}
        if set(pair) != set(ROLES):
            raise ValueError("Replay attribution requires classifier and reviewer examples for a training family.")
        row = {**pair["classifier"], "server_action": pair["reviewer"]["input"]["server_action"]}
        models = RoleModels()
        try:
            conditions = attribution(row, snapshot, models)
        finally:
            models.close()
        output = ROOT / "artifacts" / "replay" / f"{uuid4().hex[:12]}.json"
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps({
            "family_id": args.family, "recorded_at": datetime.now(timezone.utc).isoformat(),
            "versions": {key: item["version"] for key, item in snapshot.items()}, "conditions": conditions,
        }, ensure_ascii=False, indent=2), encoding="utf-8")
        print(output)
        return
    if args.command in ("rollback", "promote"):
        print(registry.transition(args.role, getattr(args, "version", None)))
        return
    rows = load_examples(args.data)
    train = select_examples(rows, args.role, "train")
    validation = select_examples(rows, args.role, "validation")
    train_hash, validation_hash = digest(train), digest(validation)
    parent = snapshot[args.role]
    if args.command == "train":
        from FineTuning.train.fit import fit

        if args.version == "base" or not re.fullmatch(VERSION_PATTERN, args.version):
            raise ValueError("Invalid candidate version.")
        output = registry.path.parent / args.role / args.version
        if output.exists():
            raise FileExistsError(f"Candidate directory exists: {output}")
        metrics = fit(parent, train, output, args.epochs)
        registry.add_candidate(parent, args.version, output, {
            **metrics, "train_sha256": train_hash, "validation_sha256": validation_hash,
        })
        print(json.dumps(metrics, indent=2))
        return

    from .local_models import RoleModels

    candidate = registry.version(args.role, args.version)
    if candidate["parent_version"] != parent["version"]:
        raise ValueError("Candidate was not trained from current active version.")
    recorded = json.loads(candidate["training"])
    if (recorded["train_sha256"], recorded["validation_sha256"]) != (train_hash, validation_hash):
        raise ValueError("Replay data differs from the frozen training/validation files.")
    verify_artifact(candidate)
    bank_cases = check_bank()
    models = RoleModels()
    try:
        before = measure(args.role, parent, validation, models)
        models.close()
        after = measure(args.role, candidate, validation, models)
    finally:
        models.close()
    report = {
        "parent_version": parent["version"], "artifact_sha256": candidate["artifact_sha256"],
        "validation_sha256": validation_hash, "bank_cases": bank_cases,
        "before": before, "after": after, "passed": qualifies(before, after),
    }
    registry.save_validation(candidate, report)
    output = args.output / "role-validations" / f"{uuid4().hex[:12]}.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({
        **report, "role": args.role, "candidate_version": candidate["version"],
        "recorded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }, indent=2), encoding="utf-8")
    refresh_comparison(args.output)
    print(json.dumps(report, indent=2))
    if not report["passed"]:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
