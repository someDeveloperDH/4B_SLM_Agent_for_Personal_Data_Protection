"""Run role experiment commands sequentially from a YAML plan."""

import argparse
import json
import re
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic
from uuid import uuid4

import yaml

from Defender.registry import VERSION_PATTERN
from Defender.roles import ROLES

from .data_processing.datasets import DATASET_SIZES
from .progress import duration
from .settings import WORKSPACE

ROOT = Path(__file__).resolve().parent
STEPS = {"generate", "baseline", "train", "evaluate", "deploy"}


def command_plan(commands):
    if not commands:
        raise ValueError("Schedule command list is empty.")
    plan = []
    for index, line in enumerate(commands, 1):
        if not isinstance(line, str) or not line.strip():
            raise ValueError(f"Schedule item {index} must be a command string.")
        lexer = shlex.shlex(line, posix=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        lexer.escape = ""
        words = list(lexer)
        if len(words) < 3 or words[:2] != ["python", "-m"]:
            raise ValueError(f"Schedule item {index} must start with python -m.")
        module, arguments = words[2], words[3:]
        options = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
        for flag in ("size", "data", "config-dir", "registry", "adapters", "reports", "epochs", "seed", "output"):
            options.add_argument(f"--{flag}")
        parsed, positional = options.parse_known_args(arguments)
        size = parsed.size
        if size and size not in DATASET_SIZES:
            raise ValueError(f"Schedule item {index}: --size must be 1k, 5k, or 10k.")
        role, version = "-", "-"
        if module in {f"FineTuning.data_processing.build_{role}_data" for role in ROLES}:
            role = module.rsplit(".", 1)[-1].removeprefix("build_").removesuffix("_data")
            step = "generate"
            if size is None:
                raise ValueError(f"Schedule item {index}: data generation requires --size for unattended execution.")
        elif module == "FineTuning.deploy" and len(positional) >= 2 and positional[0] in ROLES:
            role, version = positional[:2]
            step = "deploy"
        elif module in {f"FineTuning.{role}" for role in ROLES} and len(positional) >= 2:
            role = module.rsplit(".", 1)[-1]
            step, version = positional[:2]
            if step not in {"baseline", "train", "evaluate"}:
                raise ValueError(f"Schedule item {index}: unknown role command {step}.")
        else:
            raise ValueError(f"Schedule item {index}: unsupported experiment module or missing arguments: {module}.")
        if version != "-" and (version == "base" or not re.fullmatch(VERSION_PATTERN, version)):
            raise ValueError(f"Schedule item {index}: invalid version tag.")
        plan.append((role, size or "-", version, step, [sys.executable, "-u", "-m", *words[2:]]))
    return plan


def make_plan(settings):
    if isinstance(settings, list):
        return command_plan(settings), True
    if not isinstance(settings, dict) or set(settings) - {"jobs", "stop_on_failed_evaluation"}:
        raise ValueError("Schedule must contain jobs and optionally stop_on_failed_evaluation.")
    stop_on_failure = settings.get("stop_on_failed_evaluation", True)
    jobs = settings.get("jobs")
    if type(stop_on_failure) is not bool or not isinstance(jobs, list) or not jobs:
        raise ValueError("Schedule needs a nonempty jobs list and a boolean stop_on_failed_evaluation.")
    plan = []
    for index, job in enumerate(jobs, 1):
        if not isinstance(job, dict) or set(job) - {"role", "size", "version", "steps", "data_dir", "config_dir", "epochs"}:
            raise ValueError(f"Invalid schedule job {index}.")
        role, size, version, steps = (job.get(key) for key in ("role", "size", "version", "steps"))
        if (role not in ROLES or not isinstance(size, str) or size not in DATASET_SIZES
                or not isinstance(version, str) or version == "base" or not re.fullmatch(VERSION_PATTERN, version)
                or not isinstance(steps, list) or not steps
                or any(not isinstance(step, str) or step not in STEPS for step in steps)):
            raise ValueError(f"Job {index} requires a valid role, size, version, and ordered steps.")
        for key in ("data_dir", "config_dir"):
            if key in job and (not isinstance(job[key], str) or not job[key].strip()):
                raise ValueError(f"Job {index}: {key} must be a nonempty path.")
        epochs = job.get("epochs")
        if epochs is not None and (type(epochs) is not int or epochs < 1):
            raise ValueError(f"Job {index}: epochs must be a positive integer.")
        for step in steps:
            if step == "generate":
                args = [f"FineTuning.data_processing.build_{role}_data", "--size", size]
                if "data_dir" in job:
                    args.extend(["--output", job["data_dir"]])
            elif step == "deploy":
                args = ["FineTuning.deploy", role, version]
            else:
                args = [f"FineTuning.{role}", "--size", size]
                for key, flag in (("data_dir", "--data"), ("config_dir", "--config-dir")):
                    if key in job:
                        args.extend([flag, job[key]])
                args.extend([step, version])
                if step == "train" and epochs is not None:
                    args.extend(["--epochs", str(epochs)])
            plan.append((role, size, version, step, [sys.executable, "-u", "-m", *args]))
    return plan, stop_on_failure


def run_plan(plan, stop_on_failure, log_path, schedule_path):
    log_path.parent.mkdir(parents=True, exist_ok=True)
    print(f"실행 기록: {log_path}", flush=True)
    rejected = set()
    with log_path.open("x", encoding="utf-8") as log:
        for index, (role, size, version, step, command) in enumerate(plan, 1):
            print(f"[순차 실행 {index}/{len(plan)}] {role} · {size} · {version} · {step}", flush=True)
            print(subprocess.list2cmdline(command), flush=True)
            if step == "deploy" and (role, version) in rejected:
                print("이번 실행에서 평가를 통과하지 못한 후보의 배포를 건너뜁니다.", flush=True)
                continue
            started_at = datetime.now(timezone.utc).isoformat()
            start = monotonic()
            code = subprocess.run(command, cwd=WORKSPACE, check=False).returncode
            elapsed = monotonic() - start
            log.write(json.dumps({"role": role, "size": size, "version": version, "step": step, "argv": command,
                                  "schedule": str(schedule_path), "started_at": started_at,
                                  "elapsed_seconds": round(elapsed, 3), "exit_code": code}, ensure_ascii=False) + "\n")
            log.flush()
            print(f"[단계 결과] 종료 코드 {code} · 소요 {duration(elapsed)}", flush=True)
            if step == "evaluate" and code == 2 and not stop_on_failure:
                rejected.add((role, version))
                continue
            if step == "evaluate" and code == 0:
                rejected.discard((role, version))
            if code:
                return code
    return 2 if rejected else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", type=Path, default=ROOT / "schedule.yaml")
    parser.add_argument("--dry-run", action="store_true", help="Print commands without running them")
    parser.add_argument("--continue-on-failed-evaluation", action="store_true",
                        help="Continue after a candidate fails evaluation")
    args = parser.parse_args()
    try:
        plan, stop_on_failure = make_plan(yaml.safe_load(args.file.read_text(encoding="utf-8-sig")))
        if args.continue_on_failed_evaluation:
            stop_on_failure = False
        if args.dry_run:
            for _, _, _, _, command in plan:
                print(subprocess.list2cmdline(command))
            return
        log_path = ROOT / "reports" / "schedule-runs" / f"{uuid4().hex[:12]}.jsonl"
        raise SystemExit(run_plan(plan, stop_on_failure, log_path, args.file.resolve()))
    except (OSError, ValueError, yaml.YAMLError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
