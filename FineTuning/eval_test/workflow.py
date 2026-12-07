"""Evaluate a role candidate and write the before/after comparison."""

import csv
import json
from shutil import copyfile
from datetime import datetime, timezone
from uuid import uuid4

from Defender.lifecycle import measure, qualifies
from Defender.model_protocols import QWEN_GUARD_INPUT_VERSION
from Defender.registry import verify_artifact

from FineTuning.progress import Progress

from .case_csv import case_result, write_test_cases
from .metrics import group_metrics
from .output_retry import with_output_retry
from .relaxed import PartialItemMetrics

METRIC_SCHEMA = 8
GROUPS = {"primary": "주 지표", "auxiliary": "보조 지표"}


def metric_schema(role):
    return 9 if role == "classifier" else METRIC_SCHEMA


def measure_version(role, version, rows, models, score_example, split, *, case_records=None):
    progress = Progress(f"평가 {role} {version['version']} · {split}", len(rows))
    partial = PartialItemMetrics()
    completion = {}
    first_attempt = {}

    def capture(text, generation):
        partial.completion(text, generation)
        if case_records is not None:
            completion.update(raw_output=text, generation=generation)

    def on_retry(error):
        partial.on_retry(error)
        if case_records is not None:
            first_attempt.update(completion, error={"type": type(error).__name__, "message": str(error)})
            completion.clear()

    def record(row, predicted, stage, error, correct, scores):
        item_scores = partial.record(row, predicted)
        if case_records is not None:
            detail = {**case_result(row, predicted, stage, error, correct, scores), **completion}
            if item_scores is not None:
                detail["partial_items"] = item_scores
            if first_attempt:
                detail["first_attempt"] = first_attempt.copy()
            case_records.append(detail)
            completion.clear()
            first_attempt.clear()

    previous_completion = models.on_completion
    models.on_completion = capture
    try:
        metrics = measure(role, version, rows, with_output_retry(models, on_retry=on_retry),
                          score_example=score_example, on_progress=progress.update, on_example=record)
    finally:
        models.on_completion = previous_completion
    metrics.update(group_metrics(role, metrics))
    metrics["auxiliary"].update(partial.metrics())
    exact = metrics["primary"].get("exact_match") or metrics["auxiliary"].get("exact_match")
    if exact is not None:
        metrics["accuracy_pct"] = exact["value"]
    return metrics


def metric_text(metric):
    value = "N/A" if metric["value"] is None else f"{metric['value']:.2f}%"
    return f"{value} ({metric['numerator']:.4g}/{metric['denominator']})"


def delta(after, before):
    return None if after["value"] is None or before["value"] is None else round(after["value"] - before["value"], 4)


def baseline_path(args):
    return args.reports / args.role / args.version / "baseline" / "metrics.json"


def baseline_identity(original, hashes):
    identity = {"base_revision": original["base_revision"], "base_path": original["base_path"],
                "protocol": original["protocol"], **{f"{split}_sha256": hashes[f"{split}_sha256"]
                                                     for split in ("validation", "test")}}
    if original["protocol"] == "qwen_guard":
        identity["input_contract"] = QWEN_GUARD_INPUT_VERSION
    return identity


def evaluate_baseline(args, registry, datasets, hashes, *, score_example=None):
    from Defender.local_models import RoleModels

    path = baseline_path(args)
    if path.exists():
        raise FileExistsError(f"Baseline already recorded: {path}. Use a new version tag for a new experiment.")
    original = registry.version(args.role, "base")
    models = RoleModels()
    test_records = []
    try:
        splits = {name: measure_version(args.role, original, datasets[name], models, score_example, name,
                                        case_records=test_records if name == "test" else None)
                  for name in ("validation", "test")}
    finally:
        models.close()
    report = {"role": args.role, "experiment": args.version, "dataset_size": args.size,
              "dataset_paths": args.dataset_paths, "metric_schema": metric_schema(args.role),
              "test_cases_csv": "test_cases.csv",
              **baseline_identity(original, hashes),
              "recorded_at": datetime.now(timezone.utc).isoformat(), "splits": splits}
    path.parent.mkdir(parents=True, exist_ok=True)
    write_test_cases(path.with_name("test_cases.csv"), args.role, original["version"], test_records)
    with path.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
    with path.with_name("metrics.csv").open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["split", "group", "metric", "base_pct", "base_numerator", "base_denominator"])
        for name, metrics in splits.items():
            for group in GROUPS:
                for key, value in metrics[group].items():
                    writer.writerow([name, group, key, value["value"], value["numerator"], value["denominator"]])
    for name, metrics in splits.items():
        print(f"[{args.role} 원본 · {name}]")
        for group, label in GROUPS.items():
            print(f"  {label}")
            for key, value in metrics[group].items():
                print(f"    {key}: {metric_text(value)}")
    print(path)


def write_comparison(root, role, version, report):
    directory = root / role / version / uuid4().hex[:12]
    directory.mkdir(parents=True)
    (directory / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    with (directory / "comparison.csv").open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["split", "group", "metric", "base_pct", "active_parent_pct", "fine_tuned_pct",
                         "change_vs_base_pp", "change_vs_parent_pp", "base_numerator", "base_denominator",
                         "active_parent_numerator", "active_parent_denominator",
                         "fine_tuned_numerator", "fine_tuned_denominator"])
        for split, values in report["splits"].items():
            for group in GROUPS:
                for metric in values["base"][group]:
                    base, parent, candidate = (values[label][group][metric] for label in ("base", "before", "after"))
                    writer.writerow([split, group, metric, base["value"], parent["value"], candidate["value"],
                                     delta(candidate, base), delta(candidate, parent),
                                     base["numerator"], base["denominator"], parent["numerator"], parent["denominator"],
                                     candidate["numerator"], candidate["denominator"]])
    return directory


def evaluate_candidate(args, registry, parent, datasets, hashes, *, score_example=None):
    role, version = args.role, args.version
    from Defender.local_models import RoleModels

    candidate = registry.version(role, version)
    original = registry.version(role, "base")
    training = json.loads(candidate["training"] or "{}")
    if not training.get("require_test") or candidate["parent_version"] != parent["version"]:
        raise ValueError("Candidate must come from FineTuning and the current active role version.")
    if any(training.get(key) != hashes[key] for key in ("train_sha256", "validation_sha256")):
        raise ValueError("Training or validation data changed after training.")
    verify_artifact(candidate)
    baseline_file = baseline_path(args)
    baseline = json.loads(baseline_file.read_text(encoding="utf-8")) if baseline_file.is_file() else None
    cached_test_csv = baseline_file.with_name("test_cases.csv")
    if baseline is not None and any(baseline.get(key) != value for key, value in baseline_identity(original, hashes).items()):
        raise ValueError("Recorded baseline uses a different base model or evaluation data.")
    if baseline is not None and baseline.get("metric_schema") != metric_schema(role):
        print("기존 기준선의 평가 계약이 달라 동일 데이터로 원본 모델을 다시 평가합니다.", flush=True)
        baseline = None
    if baseline is not None and not cached_test_csv.is_file():
        print("기존 기준선에 사례별 테스트 CSV가 없어 원본 모델을 다시 평가합니다.", flush=True)
        baseline = None
    models = RoleModels()
    measured = {}
    test_records = {"base": [], "active_parent": [], "fine_tuned": []}
    try:
        for split in ("validation", "test"):
            rows = datasets[split]
            base = (baseline["splits"][split] if baseline
                    else measure_version(role, original, rows, models, score_example, split,
                                         case_records=test_records["base"] if split == "test" else None))
            before = (base.copy() if parent["version"] == "base"
                      else measure_version(role, parent, rows, models, score_example, split,
                                           case_records=test_records["active_parent"] if split == "test" else None))
            after = measure_version(role, candidate, rows, models, score_example, split,
                                    case_records=test_records["fine_tuned"] if split == "test" else None)
            measured[split] = {"base": base, "before": before, "after": after,
                               "passed": qualifies(before, after)}
    finally:
        models.close()
    report = {
        **hashes, "role": role, "base_revision": original["base_revision"], "dataset_size": args.size,
        "dataset_paths": args.dataset_paths,
        "metric_schema": metric_schema(role),
        "training_best_epoch": training.get("best_epoch"),
        "training_stopped_early": training.get("stopped_early"),
        "parent_version": parent["version"], "candidate_version": version,
        "artifact_sha256": candidate["artifact_sha256"],
        "baseline_metrics": "baseline/metrics.json" if baseline else None,
        "test_cases_csv": {"base": "test_cases_base.csv", "active_parent": (
            "test_cases_base.csv" if parent["version"] == "base" else "test_cases_active_parent.csv"
        ), "fine_tuned": "test_cases_fine_tuned.csv"},
        "validation_passed": measured["validation"]["passed"], "test_passed": measured["test"]["passed"],
        "before": measured["validation"]["before"], "after": measured["validation"]["after"], "splits": measured,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }
    report["passed"] = report["validation_passed"] and report["test_passed"]
    registry.save_validation(candidate, report)
    directory = write_comparison(args.reports, role, version, report)
    if baseline is not None:
        copyfile(cached_test_csv, directory / "test_cases_base.csv")
    for side, spec in (("base", original), ("active_parent", parent), ("fine_tuned", candidate)):
        if test_records[side]:
            write_test_cases(directory / f"test_cases_{side}.csv", role, spec["version"], test_records[side])
    for name, values in measured.items():
        print(f"[{role} {version} · {name}] {'통과' if values['passed'] else '미통과'}")
        for group, label in GROUPS.items():
            print(f"  {label}")
            print(f"  {'metric':<41} {'base':>20} {'parent':>20} {'fine-tuned':>20} {'vs base':>10}")
            for key, base in values["base"][group].items():
                parent_value, after = (values[label][group][key] for label in ("before", "after"))
                difference = delta(after, base)
                change = "N/A" if difference is None else f"{difference:+.2f}pp"
                print(f"  {key:<41} {metric_text(base):>20} {metric_text(parent_value):>20} "
                      f"{metric_text(after):>20} {change:>10}")
    print(directory)
    if not report["passed"]:
        raise SystemExit(2)


