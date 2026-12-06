"""Shared size selection and file output for all role dataset generators."""

import argparse
import json
from pathlib import Path

from .datasets import DATA_ROOT, DATASET_SIZES, dataset_counts, dataset_path


def select_size(parser, size):
    if size:
        return size
    choices = dict(zip(("1", "2", "3"), DATASET_SIZES, strict=True))
    for number, value in choices.items():
        print(f"{number}. {DATASET_SIZES[value]:,}건 ({value})", flush=True)
    try:
        answer = input("데이터 크기 선택 [1-3 또는 1k/5k/10k]> ").strip().lower()
    except EOFError:
        parser.error("비대화식 실행에서는 --size 1k, --size 5k 또는 --size 10k를 지정하세요.")
    size = choices.get(answer, answer)
    if size not in DATASET_SIZES:
        parser.error("데이터 크기는 1k, 5k, 10k 중 하나여야 합니다.")
    return size


def run_generator(role, build, *, description):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--size", choices=DATASET_SIZES)
    parser.add_argument("--recipe", choices=("legacy", "grounded-v2"), default="grounded-v2")
    args = parser.parse_args()
    if args.output is None:
        args.output = DATA_ROOT / "grounded-v2" if args.recipe == "grounded-v2" else DATA_ROOT
    size = select_size(parser, args.size)
    counts = dataset_counts(size)
    paths = {split: dataset_path(args.output, role, split, size) for split in counts}
    manifest_path = args.output / f"{role}.sources-{size}.json"
    for path in (*paths.values(), manifest_path):
        if path.exists():
            parser.exit(1, f"File already exists: {path}. Choose a different --output directory.\n")
    try:
        if args.recipe == "grounded-v2":
            from .challenge import build_challenge

            datasets, manifest = build_challenge(role, args.seed, size=size)
        else:
            datasets, manifest = build(args.seed, size=size)
        if {split: len(rows) for split, rows in datasets.items()} != counts:
            raise ValueError(f"Generated dataset does not match the requested split counts: {counts}")
        for split, path in paths.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("x", encoding="utf-8") as stream:
                for row in datasets[split]:
                    stream.write(json.dumps(row, ensure_ascii=False) + "\n")
            print(f"{split}: {len(datasets[split]):,} rows · {path}", flush=True)
        with manifest_path.open("x", encoding="utf-8") as stream:
            json.dump(manifest, stream, ensure_ascii=False, indent=2)
        print(manifest_path)
    except (OSError, ValueError, KeyError) as exc:
        parser.exit(1, f"{exc}\n")
