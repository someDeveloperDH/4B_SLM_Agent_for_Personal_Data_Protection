"""Read editable per-role model and training settings."""

import re
from math import isfinite
from pathlib import Path

import yaml

from .data_processing.datasets import DATASET_SIZES, SPLITS

WORKSPACE = Path(__file__).resolve().parent.parent
CONFIG_DIR = Path(__file__).resolve().parent / "config"


def read_settings(directory, role):
    path = directory / f"{role}.yaml"
    try:
        config = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML in {path}: {exc}") from exc
    if not isinstance(config, dict):
        raise ValueError(f"Expected a settings mapping in {path}.")
    data = config.get("data")
    if not isinstance(data, dict) or data.get("default_size") not in DATASET_SIZES:
        raise ValueError(f"{path}: data.default_size must be 1k, 5k, or 10k.")
    paths = data.get("paths")
    if not isinstance(paths, dict) or set(paths) != set(DATASET_SIZES):
        raise ValueError(f"{path}: data.paths must contain 1k, 5k, and 10k.")
    for size, splits in paths.items():
        if (not isinstance(splits, dict) or set(splits) != set(SPLITS)
                or not all(isinstance(value, str) and value.strip() for value in splits.values())):
            raise ValueError(f"{path}: data.paths.{size} requires train, validation, and test paths.")
    model, training, lora = (config[key] for key in ("model", "training", "lora"))
    if not all(isinstance(model[key], str) and model[key].strip() for key in ("name", "path", "revision")):
        raise ValueError(f"Model name, local path and revision are required in {path}.")
    if model.get("protocol") not in {"json", "qwen_guard", "gemma_json", "nemotron_guard"}:
        raise ValueError(f"Invalid model protocol in {path}.")
    for key, minimum in (("epochs", 1), ("seed", 0), ("gradient_accumulation", 1),
                         ("max_sequence_length", 2), ("patience", 0)):
        value = training[key]
        if type(value) is not int or value < minimum:
            raise ValueError(f"{path}: {key} must be an integer >= {minimum}.")
    for key in ("learning_rate", "max_grad_norm", "min_delta"):
        value = training[key]
        if (type(value) not in (int, float) or not isfinite(value) or value < 0
                or (key != "min_delta" and value == 0)):
            raise ValueError(f"{path}: invalid {key}.")
    for key in ("r", "lora_alpha"):
        if type(lora[key]) is not int or lora[key] < 1:
            raise ValueError(f"{path}: {key} must be a positive integer.")
    dropout = lora["lora_dropout"]
    targets = lora["target_modules"]
    if (type(dropout) not in (int, float) or not 0 <= dropout < 1
            or not isinstance(targets, list) or not targets
            or not all(isinstance(item, str) and item.strip() for item in targets)):
        raise ValueError(f"{path}: invalid LoRA dropout or target modules.")
    if "exclude_modules" in lora:
        pattern = lora["exclude_modules"]
        if not isinstance(pattern, str) or not pattern:
            raise ValueError(f"{path}: exclude_modules must be a nonempty regular expression.")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"{path}: invalid exclude_modules pattern: {exc}") from exc
    model["path"] = str((WORKSPACE / model["path"]).resolve())
    return config


def configured_data_paths(settings, size):
    return {split: (WORKSPACE / value).resolve() for split, value in settings["data"]["paths"][size].items()}
