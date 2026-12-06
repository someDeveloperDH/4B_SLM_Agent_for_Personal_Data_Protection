"""Train and compare one Defender role on reviewed, split JSONL datasets."""

import argparse
import json
import re
from importlib import import_module
from pathlib import Path

from Defender.registry import DEFAULT_REGISTRY, VERSION_PATTERN, Registry
from Defender.replay_data import digest
from Defender.roles import ROLES

from .data_processing.datasets import DATASET_SIZES, SPLITS, dataset_path, load_splits
from .eval_test.workflow import evaluate_baseline, evaluate_candidate
from .settings import CONFIG_DIR, configured_data_paths, read_settings
from .train.workflow import train_candidate

ROOT = Path(__file__).resolve().parent


def execute(args, registry, *, score_example=None, fit_role=None):
    if args.command == "init":
        if bool(args.base) != bool(args.revision):
            raise ValueError("--base and --revision must be supplied together.")
        if args.base:
            overrides = json.loads(args.role_bases.read_text(encoding="utf-8-sig")) if args.role_bases else None
            registry.initialize(args.base, args.revision, overrides)
        else:
            if args.role_bases:
                raise ValueError("Use the role settings files or pass --base and --revision with --role-bases.")
            bases = {role: read_settings(args.config_dir, role)["model"] for role in ROLES}
            registry.initialize(None, None, bases)
        return

    role, version = args.role, args.version
    if version == "base" or re.fullmatch(VERSION_PATTERN, version) is None:
        raise ValueError("Invalid candidate version.")
    config = read_settings(args.config_dir, role)
    args.size = args.size or config["data"]["default_size"]
    paths = (configured_data_paths(config, args.size) if args.data is None
             else {split: dataset_path(args.data.resolve(), role, split, args.size) for split in SPLITS})
    include_test = args.command != "train"
    args.dataset_paths = {split: str(path) for split, path in paths.items() if include_test or split != "test"}
    print(f"[데이터] {role} · {args.size}", flush=True)
    for split, path in args.dataset_paths.items():
        print(f"  {split}: {path}", flush=True)
    parent = registry.snapshot()[role]
    datasets = load_splits(args.data, role, include_test=include_test, size=args.size, paths=paths)
    hashes = {f"{split}_sha256": digest(rows) for split, rows in datasets.items()}
    if args.command == "train":
        train_candidate(args, registry, parent, datasets, hashes, config=config, fit_role=fit_role)
    elif args.command == "baseline":
        evaluate_baseline(args, registry, datasets, hashes, score_example=score_example)
    else:
        evaluate_candidate(args, registry, parent, datasets, hashes, score_example=score_example)


def main(role=None, *, score_example=None, fit_role=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    parser.add_argument("--data", type=Path, help="Override YAML paths with standard filenames under this directory")
    parser.add_argument("--size", choices=DATASET_SIZES, help="Override data.default_size in the role YAML")
    parser.add_argument("--adapters", type=Path, default=ROOT / "adapters")
    parser.add_argument("--reports", type=Path, default=ROOT / "reports")
    parser.add_argument("--config-dir", type=Path, default=CONFIG_DIR)
    commands = parser.add_subparsers(dest="command", required=True)
    if role is None:
        init = commands.add_parser("init")
        init.add_argument("--base", type=Path)
        init.add_argument("--revision")
        init.add_argument("--role-bases", type=Path)
    for name in ("baseline", "train", "evaluate"):
        command = commands.add_parser(name)
        if role is None:
            command.add_argument("role", choices=ROLES)
        else:
            command.set_defaults(role=role)
        command.add_argument("version")
        if name == "train":
            command.add_argument("--epochs", type=int, help="Override the role settings for this run")
    args = parser.parse_args()
    if role is None and args.command != "init":
        module = import_module(f"FineTuning.{args.role}")
        score_example, fit_role = module.score_example, module.fit_role
    try:
        execute(args, Registry(args.registry), score_example=score_example, fit_role=fit_role)
    except (OSError, ValueError, RuntimeError, KeyError, ImportError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
