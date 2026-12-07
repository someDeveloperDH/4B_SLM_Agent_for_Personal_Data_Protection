"""Generate only new reviewer adapter answers and reuse a saved baseline comparison."""

import argparse
import json
from pathlib import Path
from shutil import copyfile
import subprocess
import sys
from uuid import uuid4

from Defender.fixtures import read_rows
from Defender.local_models import RoleModels
from Defender.registry import DEFAULT_REGISTRY, Registry, verify_artifact
from Defender.task_generation import OUTPUT_CONTRACT_VERSION
from FineTuning.baseline_test import evaluate_role

from .judge import JUDGE_OPTIONS, RUBRIC_VERSION


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline_judge", type=Path, help="Completed judge run directory")
    parser.add_argument("--version", default="1k-grounded-v2")
    args = parser.parse_args()
    role = "reviewer"
    try:
        metadata = json.loads((args.baseline_judge / "metrics.json").read_text(encoding="utf-8"))
        if metadata["rubric_version"] != RUBRIC_VERSION or metadata["judge_options"] != JUDGE_OPTIONS:
            raise ValueError("Saved baseline judgments use different judge settings.")
        source = Path(metadata["source"])
        baseline = source / role
        baseline_metrics = json.loads((baseline / "metrics.json").read_text(encoding="utf-8"))
        saved = read_rows(baseline / "cases.jsonl")
        judged_ids = {row["example_id"] for row in read_rows(args.baseline_judge / "judgments.jsonl")
                      if row["role"] == role and row["side"] == "base"}
        if not saved or judged_ids != {row["example_id"] for row in saved}:
            raise ValueError("The reviewer baseline does not have a complete saved judgment set.")
        spec = Registry(DEFAULT_REGISTRY).version(role, args.version)
        verify_artifact(spec)
        if (baseline_metrics["base_revision"] != spec["base_revision"]
                or baseline_metrics["evaluation_contract"] != OUTPUT_CONTRACT_VERSION):
            raise ValueError("The reviewer candidate and saved baseline use different evaluation settings.")
        rows = [{"example_id": row["example_id"], "input": row["input"], "chosen": row["expected"]} for row in saved]
        output = source.parent / f"reviewer-recheck-{uuid4().hex[:12]}"
        directory = output / role
        directory.mkdir(parents=True)
        print(f"검수 재평가 결과: {output}", flush=True)
        for name in ("cases.jsonl", "metrics.json"):
            copyfile(baseline / name, directory / name)
        candidate = evaluate_role(role, spec, rows, directory / "candidate", RoleModels, judge_only=True)
        (directory / "candidate" / "metrics.json").write_text(json.dumps(candidate, indent=2), encoding="utf-8")
        result = subprocess.run([sys.executable, "-u", "-m", "FineTuning.eval_test.judge", str(output),
                                 "--model", metadata["model"], "--reuse-baseline-judge", str(args.baseline_judge)],
                                check=False)
        raise SystemExit(result.returncode)
    except (OSError, KeyError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
