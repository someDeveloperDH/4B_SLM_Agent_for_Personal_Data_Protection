"""Re-evaluate original role models on the test split and save per-case diagnostics."""

import argparse
import csv
from collections import Counter
from importlib import import_module
import json
from pathlib import Path
from random import Random
import subprocess
import sys
from uuid import uuid4

from Defender.lifecycle import measure
from Defender.registry import DEFAULT_REGISTRY, Registry
from Defender.replay_data import digest
from Defender.roles import ROLES
from Defender.task_generation import OUTPUT_CONTRACT_VERSION

from .data_processing.datasets import DATA_ROOT, DATASET_SIZES, load_splits
from .eval_test.case_csv import write_test_cases
from .eval_test.metrics import group_metrics, rate
from .eval_test.output_retry import with_output_retry
from .eval_test.relaxed import PartialItemMetrics
from .eval_test.workflow import GROUPS, metric_schema, metric_text
from .progress import Progress


def evaluate_role(role, spec, rows, output, model_factory, *, judge_only=False):
    stages, reasons, field_totals, field_correct = Counter(), Counter(), Counter(), Counter()
    retries = Counter()
    partial = PartialItemMetrics()
    completion = {}
    attempts = []
    records = []

    def on_completion(text, generation):
        completion.update(raw_output=text, generation=generation)
        partial.completion(text, generation)

    def on_retry(error):
        attempts.append({**completion, "error": {"type": type(error).__name__, "message": str(error)}})
        completion.clear()
        partial.on_retry(error)

    output.mkdir()
    score_example = import_module(f"FineTuning.{role}").score_example
    progress = Progress(f"평가 {role} {spec.get('version', 'base')} · test", len(rows))
    with (output / "cases.jsonl").open("x", encoding="utf-8") as stream:
        def record(row, predicted, stage, error, correct, scores):
            if error is None:
                status = "pass" if correct else "content_mismatch"
            elif stage == "validation":
                status = "contract_validation_error"
            elif isinstance(error, json.JSONDecodeError):
                status = "json_parse_error"
            else:
                status = "protocol_error" if "raw_output" in completion else "inference_input_error"
            stages[status] += 1
            for key, match in scores.items():
                if type(match) is bool:
                    field_totals[key] += 1
                    field_correct[key] += int(match)
            detail = {"example_id": row["example_id"], "status": status, "input": row["input"], "expected": row["chosen"],
                      "parsed_output": predicted, "evaluation_stage": stage if error is not None else "scored",
                      "scores": {} if judge_only else scores, **completion}
            if attempts:
                retries["attempted"] += 1
                retries["recovered"] += int(error is None)
                detail["first_attempt"] = attempts[0]
            if error is not None:
                reasons[f"{status}: {type(error).__name__}: {error}"] += 1
                detail["error"] = {"type": type(error).__name__, "message": str(error)}
                detail["error"].update(getattr(error, "generation_diagnostics", {}))
            item_scores = partial.record(row, predicted)
            if item_scores is not None and not judge_only:
                detail["partial_items"] = item_scores
            stream.write(json.dumps(detail, ensure_ascii=False) + "\n")
            records.append(detail)
            completion.clear()
            attempts.clear()

        models = model_factory(on_completion=on_completion)
        try:
            metrics = measure(role, spec, rows, with_output_retry(models, on_retry=on_retry), score_example=score_example,
                              on_progress=progress.update, on_example=record)
        finally:
            models.close()
    write_test_cases(output / "test_cases.csv", role, spec.get("version", "base"), records)
    if judge_only:
        return {"role": role, "split": "test", "base_revision": spec["base_revision"],
                "evaluation_contract": OUTPUT_CONTRACT_VERSION, "evaluation": "llm_judge",
                "test_sha256": digest(rows), "cases": len(rows)}
    metrics.update(group_metrics(role, metrics))
    valid = len(rows) - metrics["malformed"]
    diagnostics = {"output_contract_passed": rate(valid, len(rows)),
                   "first_attempt_contract_passed": rate(valid - retries["recovered"], len(rows)),
                   "format_retry_recovery_rate": rate(retries["recovered"], retries["attempted"]),
                   "content_pass_among_valid": rate(stages["pass"], valid),
                   **{f"{key}_accuracy_among_valid": rate(field_correct[key], total)
                      for key, total in field_totals.items()}}
    diagnostics.update(partial.metrics())
    if role == "classifier":
        diagnostics = {}
    return {"role": role, "split": "test", "base_revision": spec["base_revision"],
            "evaluation_contract": OUTPUT_CONTRACT_VERSION,
            "metric_schema": metric_schema(role),
            "test_sha256": digest(rows), "protocol": spec["protocol"], "stages": dict(stages),
            "error_reasons": dict(reasons), "diagnostics": diagnostics, **metrics}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=ROLES, action="append", help="Repeat to select roles. Defaults to all six.")
    parser.add_argument("--size", choices=DATASET_SIZES, default="1k")
    parser.add_argument("--data", type=Path, default=DATA_ROOT / "grounded-v2")
    parser.add_argument("--output", type=Path, default=Path(__file__).resolve().parent / "reports" / "baseline-test")
    parser.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    parser.add_argument("--limit", type=int, help="Evaluate a seeded sample of this many test cases per role.")
    parser.add_argument("--seed", type=int, default=42, help="Seed for test sampling with --limit.")
    parser.add_argument("--compare-version", help="Evaluate a trained adapter on the same cases per role.")
    parser.add_argument("--judge-model", help="Run the local Ollama judge after both models finish test inference.")
    args = parser.parse_args()
    if args.limit is not None and args.limit < 1:
        parser.error("--limit must be positive.")
    if args.judge_model is not None:
        from .eval_test.judge import RULES

        if args.compare_version is None:
            parser.error("--judge-model requires --compare-version.")
        if not any(role in RULES for role in (args.role or ROLES)):
            parser.error("--judge-model requires at least one structured-generation role.")
    from Defender.local_models import RoleModels

    try:
        roles = tuple(dict.fromkeys(args.role)) if args.role else ROLES
        registry = Registry(args.registry)
        inputs = {role: (registry.version(role, "base"),
                         load_splits(args.data, role, include_test=True, size=args.size, test_only=True)["test"])
                  for role in roles}
        candidates = ({role: registry.version(role, args.compare_version) for role in roles}
                      if args.compare_version is not None else {})
        if any(not spec["adapter_path"] for spec in candidates.values()):
            parser.error("--compare-version must select a trained adapter for every selected role.")
        if args.limit is not None and any(args.limit > len(rows) for _, rows in inputs.values()):
            parser.error("--limit exceeds the number of cases in the test split.")
        run = args.output / uuid4().hex[:12]
        run.mkdir(parents=True)
        print(f"[저장 경로] {run}", flush=True)
        with (run / "metrics.csv").open("x", encoding="utf-8-sig", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["role", "split", "group", "metric", "value_pct", "numerator", "denominator"])
            for role, (spec, rows) in inputs.items():
                judge_only = args.judge_model is not None and role in RULES
                source_count, source_hash = len(rows), digest(rows)
                if args.limit is not None and args.limit < source_count:
                    rows = Random(args.seed).sample(rows, args.limit)
                report = evaluate_role(role, spec, rows, run / role, RoleModels, judge_only=judge_only)
                report["sample"] = {"source_count": source_count, "source_sha256": source_hash,
                                    "limit": args.limit, "seed": args.seed if args.limit is not None else None}
                (run / role / "metrics.json").write_text(json.dumps(report, ensure_ascii=False, indent=2),
                                                         encoding="utf-8")
                print(f"[{role} 원본 · test] " + ("답변 저장 완료" if judge_only else str(report["stages"])))
                for group in (*GROUPS, "diagnostics"):
                    for key, metric in report.get(group, {}).items():
                        writer.writerow([role, "test", group, key, metric["value"], metric["numerator"],
                                         metric["denominator"]])
                        if group != "auxiliary" or role == "classifier":
                            print(f"  {key}: {metric_text(metric)}")
                stream.flush()
                if role in candidates:
                    candidate_dir = run / role / "candidate"
                    candidate = evaluate_role(role, candidates[role], rows, candidate_dir, RoleModels,
                                              judge_only=judge_only)
                    (candidate_dir / "metrics.json").write_text(json.dumps(candidate, ensure_ascii=False, indent=2),
                                                                encoding="utf-8")
                    if len(rows) == 1:
                        pair = {"role": role, "example_id": rows[0]["example_id"], "input": rows[0]["input"],
                                "expected": rows[0]["chosen"], "candidate_version": args.compare_version}
                        for label, directory in (("base", run / role), ("fine_tuned", candidate_dir)):
                            details = json.loads((directory / "cases.jsonl").read_text(encoding="utf-8"))
                            pair[label] = {key: value for key, value in details.items()
                                           if key not in ("input", "expected", "example_id")}
                        (run / role / "side-by-side.json").write_text(json.dumps(pair, ensure_ascii=False, indent=2),
                                                                      encoding="utf-8")
                        print(json.dumps(pair, ensure_ascii=False, indent=2), flush=True)
        if args.judge_model is not None:
            print("[로컬 LLM 저지 시작] 조사·대응·보고·검수", flush=True)
            status = subprocess.run([sys.executable, "-m", "FineTuning.eval_test.judge", str(run),
                                     "--model", args.judge_model], check=False).returncode
            if status:
                parser.exit(status, f"LLM judge failed. Saved test outputs: {run}\n")
    except (OSError, ValueError, RuntimeError, KeyError, ImportError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
