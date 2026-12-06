"""Train and register one role candidate."""

import json
from pathlib import Path

from Defender.lora_targets import prepare_lora

from .fit import fit


def train_candidate(args, registry, parent, datasets, hashes, *, config, fit_role=None):
    role, version = args.role, args.version
    output = args.adapters / role / version
    if output.exists():
        raise FileExistsError(f"Candidate already exists: {output}")
    base = config["model"]
    if (Path(base["path"]) != Path(parent["base_path"]) or base["revision"] != parent["base_revision"]
            or base["protocol"] != parent["protocol"]):
        raise ValueError("Role model settings differ from the registry. Initialize a new registry for a different base.")
    lora, target_counts = prepare_lora(parent, config["lora"])
    if parent["adapter_path"]:
        inherited = json.loads((Path(parent["adapter_path"]) / "adapter_config.json").read_text(encoding="utf-8"))
        if (any(inherited[key] != lora[key] for key in ("r", "lora_alpha", "lora_dropout"))
                or set(inherited["target_modules"]) != set(lora["target_modules"])
                or inherited.get("exclude_modules") != lora.get("exclude_modules")):
            raise ValueError("An existing adapter keeps its LoRA architecture. Use a base registry to change it.")
    options = dict(config["training"])
    configured_epochs = options.pop("epochs")
    epochs = configured_epochs if args.epochs is None else args.epochs
    metrics = (fit_role or fit)(parent, datasets["train"], output, epochs,
                               validation=datasets["validation"], lora=lora, **options)
    record = {**metrics, **hashes, "dataset_size": args.size, "dataset_paths": args.dataset_paths,
              "model": base, "lora": lora, "lora_target_counts": target_counts, "require_test": True}
    registry.add_candidate(parent, version, output, record)
    report = args.reports / role / version / "training.json"
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(json.dumps(record, indent=2), encoding="utf-8")
    print(output)
    print(report)
