"""Check LoRA target names against the local checkpoint without loading weights."""

import json
import re
import struct
from pathlib import Path


def checkpoint_modules(source):
    root = Path(source)
    index = root / "model.safetensors.index.json"
    if index.is_file():
        keys = json.loads(index.read_text(encoding="utf-8"))["weight_map"]
    else:
        with (root / "model.safetensors").open("rb") as stream:
            header = stream.read(8)
            if len(header) != 8:
                raise ValueError(f"Incomplete safetensors header: {root}")
            size = struct.unpack("<Q", header)[0]
            if not 0 < size <= 64 * 1024 * 1024:
                raise ValueError(f"Unexpected safetensors header size: {root}")
            keys = json.loads(stream.read(size))
    return {key.removesuffix(".weight") for key in keys if key.endswith(".weight")}


def check_targets(names, options, label):
    exclusion = options.get("exclude_modules")
    allowed = [name for name in names if not exclusion or not re.fullmatch(exclusion, name)]
    matched = {target: sum(name == target or name.endswith("." + target) for name in allowed)
               for target in options["target_modules"]}
    missing = [target for target, count in matched.items() if not count]
    if missing:
        available = ", ".join(sorted({name.rsplit(".", 1)[-1] for name in allowed if "_proj" in name}))
        raise ValueError(f"{label}: LoRA targets not found: {', '.join(missing)}. Projection modules: {available}")
    return matched


def prepare_lora(spec, options):
    modules = checkpoint_modules(spec["base_path"])
    if options is None:
        fused = any(name.endswith(".qkv_proj") for name in modules)
        options = {"r": 8, "lora_alpha": 16, "lora_dropout": 0.05,
                   "target_modules": ["qkv_proj", "o_proj"] if fused else ["q_proj", "v_proj"]}
    options = dict(options)
    if spec.get("protocol") in ("gemma_json", "nemotron_guard"):
        options.setdefault("exclude_modules", r".*\bvision_tower\b.*")
    target_counts = check_targets(modules, options, spec.get("role", str(spec["base_path"])))
    return options, target_counts
