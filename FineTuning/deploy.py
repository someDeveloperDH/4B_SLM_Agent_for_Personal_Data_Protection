"""Activate a tested FineTuning adapter for its corresponding Defender role."""

import argparse
import json
from pathlib import Path

from Defender.registry import DEFAULT_REGISTRY, Registry
from Defender.roles import ROLES


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    parser.add_argument("role", choices=ROLES)
    parser.add_argument("version")
    args = parser.parse_args()
    registry = Registry(args.registry)
    try:
        candidate = registry.version(args.role, args.version)
        if not json.loads(candidate["training"] or "{}").get("require_test"):
            raise ValueError("This command requires a candidate trained in FineTuning.")
        print(f"{args.role}: {registry.transition(args.role, args.version)}")
    except (ValueError, OSError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
