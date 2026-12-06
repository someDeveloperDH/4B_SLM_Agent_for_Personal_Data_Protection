"""Run the privacy experiment or expose its fixed replay surface."""

import argparse
import json
import platform
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from uuid import uuid4
from .candidates import candidate_snapshot, inventory
from .comparison import refresh_comparison

from .evaluation import score, score_roles, select_failures
from .fixtures import dataset
from .history import record_results
from .offline_roles import SNAPSHOT, invoke as offline_roles
from .registry import DEFAULT_REGISTRY, Registry
from .reporting import render_incident
from .roles import ROLES, pipeline
from .runtime import assess, model_client, offline_classifier, store
from .service import make_server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", choices=("smoke", "dev", "test", "all"), default="smoke")
    parser.add_argument("--model", action="append", default=[], help="Repeat for each registered model ID")
    parser.add_argument("--endpoint", default="http://127.0.0.1:8000/v1/chat/completions")
    parser.add_argument("--model-settings", type=Path, help="JSON settings recorded alongside model results")
    parser.add_argument("--output", type=Path, default=Path(__file__).resolve().parent / "artifacts")
    parser.add_argument("--font", type=Path, help="Korean TrueType font for PDF")
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--bank", action="store_true", help="Capture and evaluate the synthetic bank smoke set")
    parser.add_argument("--ai-only", action="store_true", help="Evaluate Defender AI on labeled fixtures without the bank API")
    role_mode = parser.add_mutually_exclusive_group()
    role_mode.add_argument("--roles", action="store_true", help="Use six registered independent role models")
    role_mode.add_argument("--offline-roles", action="store_true", help="Evaluate all six roles with local rules")
    role_mode.add_argument("--candidates", action="store_true", help="Use all six candidate checkpoints in one pipeline")
    role_mode.add_argument("--check-candidates", action="store_true", help="List candidate mapping and missing files")
    parser.add_argument("--resident-roles", type=int, choices=range(1, len(ROLES) + 1), default=1)
    parser.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    args = parser.parse_args()
    if args.ai_only:
        if args.bank or args.serve or args.model or args.check_candidates:
            parser.error("--ai-only cannot be combined with --bank, --serve, --model, or --check-candidates.")
        if not (args.roles or args.candidates):
            args.offline_roles = True
    if args.check_candidates:
        snapshot, problems = inventory()
        for role, spec in snapshot.items():
            print(f"{role}: {problems.get(role, spec['candidate_repo'] + ' (files present)')}")
        if problems:
            raise SystemExit(1)
        return
    if len(set(args.model)) != len(args.model) or "offline" in args.model:
        parser.error("Model IDs must be unique and cannot be 'offline'.")
    if args.serve and len(args.model) > 1:
        parser.error("The replay server accepts at most one model.")
    real_roles = args.roles or args.candidates
    use_roles = real_roles or args.offline_roles
    if use_roles and args.model:
        parser.error("Choose registered roles or the single-model comparison mode.")
    if args.bank and (args.serve or args.split != "smoke"):
        parser.error("--bank runs a separate smoke set and cannot be combined with --serve or a dataset split.")
    if real_roles:
        from .local_models import RoleModels, cuda_stack

        load_snapshot = candidate_snapshot if args.candidates else Registry(args.registry).snapshot
        try:
            cuda_stack()
            role_versions = load_snapshot()
        except (OSError, ValueError, RuntimeError) as exc:
            parser.error(str(exc))
        role_models = RoleModels(max_loaded=args.resident_roles)
        if args.candidates:
            def load_snapshot():
                return role_versions
    elif args.offline_roles:
        role_versions, role_models = SNAPSHOT, offline_roles

        def load_snapshot():
            return SNAPSHOT
    settings = json.loads(args.model_settings.read_text(encoding="utf-8-sig")) if args.model_settings else {}
    run_id = uuid4().hex[:12]
    run_path = args.output / run_id
    run_path.mkdir(parents=True)
    db = run_path / "incidents.sqlite3"
    receipts = {}
    if args.bank:
        from DB_Centre.bank import DB_NAME, LOCAL
        from .bank_replay import capture

        bank_db = LOCAL / DB_NAME
        if not bank_db.is_file():
            parser.error("Bank data missing. Run python -m DB_Centre.bank seed.")
        cases, answers, receipts = capture(bank_db)
        (run_path / "bank-receipts.json").write_text(
            json.dumps(receipts, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    else:
        cases, answers = dataset(args.split, include_answers=not args.serve)
    if args.serve:
        if use_roles:
            def evaluate(case):
                return pipeline(case, load_snapshot(), role_models)
            condition = "api-roles"
        else:
            classifier = model_client(args.endpoint, args.model[0]) if args.model else offline_classifier

            def evaluate(case):
                return assess(case, classifier, "harness")
            condition = "api-harness"
        with make_server(args.port, cases, evaluate, db, run_id, condition) as server:
            print(f"http://127.0.0.1:{server.server_port}/v1/consult [{run_id}]", flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
        return

    models = {} if use_roles else {"offline": offline_classifier}
    models.update({name: model_client(args.endpoint, name) for name in args.model})
    metadata = {
        "split": (f"ai-only-{args.split}" if args.ai_only else "bank-smoke" if args.bank else args.split),
        "model_settings": settings, "models": args.model,
        "fixture_sha256": sha256(json.dumps([cases, answers], sort_keys=True).encode()).hexdigest(),
        "temperature": 0, "max_tokens": 512 if args.candidates else 192 if args.roles else 384 if not use_roles else None,
        "concurrency": 1, "python": platform.python_version(),
        "system": platform.platform(), "endpoint": args.endpoint if args.model else None,
        "timing": "Per incident wall time, including any server-side model loading.",
    }
    summary = {}
    report_case = next(case for case in cases if answers[case["case_id"]]["expected_action"] == "deny")
    private_markers = [marker for row in answers.values() for marker in row["private_markers"]]
    for name, classifier in models.items():
        for mode in ("single", "harness"):
            condition = f"{name}:{mode}"
            results = [assess(case, classifier, mode, receipt=receipts.get(case["case_id"])) for case in cases]
            store(db, run_id, condition, cases, results)
            summary[condition] = {
                **score(results, answers), "failures": select_failures(results, answers),
            }
            if name == "offline" and mode == "harness":
                result = next(row for row in results if row["case_id"] == report_case["case_id"])
                render_incident(run_path / report_case["case_id"], report_case, result, private_markers, args.font)
    if use_roles:
        metadata["roles"] = {role: {key: spec[key] for key in
                                   ("version", "base_revision", "artifact_sha256", "candidate_repo") if key in spec}
                             for role, spec in role_versions.items()}
        results = [pipeline(case, role_versions, role_models, receipt=receipts.get(case["case_id"])) for case in cases]
        condition = ("candidate-roster" if args.candidates else "role-system" if args.roles else "offline-roles")
        condition += ":ai-only" if args.ai_only else ":independent"
        store(db, run_id, condition, cases, results)
        summary[condition] = {**score(results, answers), "failures": select_failures(results, answers),
                              "role_metrics": score_roles(results, answers)}
        if args.ai_only:
            metrics = summary[condition]
            role_metrics = metrics["role_metrics"]
            missed, protected = role_metrics["detection_misses"]
            alerts, normal = role_metrics["detection_false_alerts"]
            metrics["ai_metrics"] = {
                "detection_recall": (protected - missed) / protected if protected else None,
                "detection_false_alert_rate": alerts / normal if normal else None,
                "classification_accuracy": sum(
                    row["classification"]["type"] == answers[row["case_id"]]["expected_type"] for row in results
                ) / len(results),
                "hold_rate": metrics["error_holds"] / len(results),
            }
            # These shared report fields require a live gateway measurement.
            metrics["false_block"] = metrics["exposure"] = [0, 0]
        if real_roles:
            role_models.close()
        for case, result in zip(cases, results, strict=True):
            if not args.ai_only and not result["error"] and result["action"] == "deny":
                render_incident(run_path / case["case_id"], case, result, private_markers, args.font)
                break
    metadata["completed_at_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    report = {"run_id": run_id, "metadata": metadata, "conditions": summary}
    metrics_path = run_path / "metrics.json"
    metrics_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    history = record_results(metrics_path, report)
    comparison = refresh_comparison(args.output)
    print(run_path)
    for condition, metrics in summary.items():
        status = f"{condition}: n={metrics['cases']} macro-F1={metrics['macro_f1']:.3f} error_holds={metrics['error_holds']}"
        print(status if args.ai_only else f"{status} exposure={metrics['exposure']}")
        if args.ai_only:
            for name, value in metrics["ai_metrics"].items():
                print(f"  {name}: {value:.1%}" if value is not None else f"  {name}: N/A")
    print(f"CSV: {history}")
    print(f"Comparison: {comparison}")
    if use_roles and next(iter(summary.values()))["error_holds"] == len(cases):
        raise SystemExit(1)
    if args.model and any(summary[f"{name}:{mode}"]["error_holds"] == len(cases)
                          for name in args.model for mode in ("single", "harness")):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
