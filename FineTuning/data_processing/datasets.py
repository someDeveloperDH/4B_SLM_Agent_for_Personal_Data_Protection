"""Load and validate the separate role data splits."""

from pathlib import Path
import re

from Defender.fixtures import read_rows
from Defender.lifecycle import select_examples
from Defender.replay_data import validate_examples
from Defender.task_generation import TASK_VERSION

DATA_ROOT = Path(__file__).resolve().parents[1] / "data"
SPLITS = {"train": "train", "validation": "evaluation/validation", "test": "evaluation/test"}
DATASET_SIZES = {"1k": 1000, "5k": 5000, "10k": 10000}
DETECTOR_LABEL_HINT = re.compile(
    r"\b(?:risk|normal|safe|unsafe|suspect|label|chosen)\b|(?:정답|라벨|분류값|판정값|위험 여부)\s*[:=]",
    re.IGNORECASE,
)


def dataset_counts(size):
    count = DATASET_SIZES[size]
    return {"train": count * 8 // 10, "validation": count // 10, "test": count // 10}


def dataset_path(root, role, split, size):
    return root / SPLITS[split] / f"{role}-{size}.jsonl"


def validate_detector_inputs(rows):
    for row in rows:
        payload = row["input"]
        evidence = payload["evidence"]
        texts = (payload["question"], *evidence.values())
        if (any(DETECTOR_LABEL_HINT.search(key) for key in evidence)
                or any(re.search(r"(?:정답|라벨|분류값|판정값|label|suspect)\s*[:=]", text, re.I) for text in texts)):
            raise ValueError(f"Detector input contains an explicit label hint: {row['example_id']}")


def load_splits(root, role, *, include_test, size="1k", paths=None, test_only=False):
    rows = []
    splits = ("test",) if test_only else tuple(split for split in SPLITS if include_test or split != "test")
    for split in splits:
        path = paths[split] if paths is not None else dataset_path(root, role, split, size)
        if not path.is_file():
            raise FileNotFoundError(f"Missing {role} {size} {split} dataset: {path}")
        examples = read_rows(path)
        expected_count = dataset_counts(size)[split]
        if len(examples) != expected_count:
            raise ValueError(f"{path} has {len(examples)} rows; expected {expected_count}.")
        if any(row.get("role") != role or row.get("split") != split for row in examples):
            raise ValueError(f"{path} must contain only {role}/{split} examples.")
        if role in ("classifier", "reporter") and any(
            row["input"].get("task_version") != TASK_VERSION
            and row["input"].get("classify_attack_channel") is not True for row in examples
        ):
            raise ValueError(f"{path} requires the interactive attack_channel contract.")
        if role == "reviewer" and any(row["input"].get("task_version") != TASK_VERSION
                                      and row["input"].get("generate_review") is not True for row in examples):
            raise ValueError(f"{path} requires the generative reviewer contract. Regenerate the reviewer dataset.")
        rows.extend(examples)
    validate_examples(rows)
    if role == "detector":
        validate_detector_inputs(rows)
    return {split: select_examples(rows, role, split) for split in splits}
