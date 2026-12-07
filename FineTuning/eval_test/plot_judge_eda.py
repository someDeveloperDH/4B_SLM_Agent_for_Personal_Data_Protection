"""Plot paired baseline and fine-tuned LLM judge scores from saved results."""

import argparse
from collections import Counter
import json
from pathlib import Path
from statistics import mean

from Defender.fixtures import read_rows


ROLES = ("investigator", "responder", "reporter", "reviewer")
SIDES = ("base", "fine_tuned")
LABELS = ("Baseline", "Fine-Tuned")
COLORS = ("#62768B", "#086B63")
CONFIG_KEYS = ("model", "rubric_version", "rubric", "role_rubrics", "response_instructions", "judge_options")


def load_run(directory):
    metadata = json.loads((directory / "metrics.json").read_text(encoding="utf-8"))
    judgments = {}
    for row in read_rows(directory / "judgments.jsonl"):
        key = (row["role"], row["side"], row["example_id"])
        if key in judgments:
            raise ValueError(f"Duplicate judgment: {key}")
        judgments[key] = row
    return metadata, judgments


def role_scores(role, metadata, judgments):
    role_dir = Path(metadata["source"]) / role
    indexed = []
    for side, directory in zip(SIDES, (role_dir, role_dir / "candidate")):
        path = directory / "cases.jsonl"
        if not path.is_file():
            raise ValueError(f"{side}: source cases.jsonl is missing")
        rows = read_rows(path)
        by_id = {row["example_id"]: row for row in rows}
        if not by_id or len(by_id) != len(rows):
            raise ValueError(f"{side}: missing or duplicate source cases")
        scores = {case_id: judgment for (task, model, case_id), judgment in judgments.items()
                  if task == role and model == side}
        blank = sum(not isinstance(row.get("raw_output"), str) or not row["raw_output"].strip()
                    for row in by_id.values())
        if blank:
            raise ValueError(f"{side}: {blank}/{len(by_id)} source answers are empty")
        if by_id.keys() != scores.keys() or any(type(row["score"]) is not int or not 1 <= row["score"] <= 5
                                                 for row in scores.values()):
            raise ValueError(f"{side}: judgments are incomplete or contain invalid scores")
        indexed.append((by_id, scores))

    (base_rows, base), (candidate_rows, candidate) = indexed
    if base.keys() != candidate.keys() or any(
        base_rows[key].get(field) != candidate_rows[key].get(field)
        for key in base for field in ("input", "expected")
    ):
        raise ValueError("Baseline and Fine-Tuned cases do not match")
    checklist = []
    for side in (base, candidate):
        fulfilled = total = 0
        for key, row in side.items():
            n, d = row["checklist_fulfilled"], row["checklist_total"]
            if type(n) is not int or type(d) is not int or d != len(base_rows[key]["expected"]["items"]) or not 0 <= n <= d:
                raise ValueError(f"Invalid checklist counts for {key}")
            fulfilled += n
            total += d
        if not total:
            raise ValueError("No checklist items")
        checklist.append((fulfilled, total))
    return ([row["score"] for row in base.values()], [candidate[key]["score"] for key in base]), checklist


def draw_charts(scores, checklists, unavailable, output):
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update({"axes.spines.top": False, "axes.spines.right": False, "font.size": 10})
    width = 0.34
    figure, ax = plt.subplots(figsize=(10, 5.2), layout="constrained")
    for index, role in enumerate(ROLES):
        if role not in scores:
            ax.text(index, 0.28, "No valid pair", ha="center", color="#55616B", fontsize=9)
            continue
        pair = scores[role]
        values = [mean(group) for group in pair]
        for side, (value, color) in enumerate(zip(values, COLORS)):
            bars = ax.bar(index + (side - 0.5) * width, value, width, color=color)
            ax.bar_label(bars, fmt="%.2f", padding=3)
        ax.text(index, 0.20, f"Δ {values[1] - values[0]:+.2f}", ha="center", color="white", weight="bold",
                bbox={"facecolor": "#253541", "edgecolor": "none", "pad": 3})
    ax.set(title="Mean LLM judge score before and after fine-tuning", ylabel="Mean score (1–5)",
           ylim=(0, 5.6), xlim=(-0.50, len(ROLES) - 0.50))
    ax.set_xticks(range(len(ROLES)), [f"{role.title()}\n(n={len(scores[role][0])})" if role in scores
                                     else role.title() for role in ROLES])
    handles = [plt.Rectangle((0, 0), 1, 1, color=color) for color in COLORS]
    ax.legend(handles, LABELS, loc="upper right", frameon=False)
    ax.grid(axis="y", alpha=0.22)
    ax.set_axisbelow(True)
    figure.savefig(output / "judge-mean-before-after.png", dpi=180)
    plt.close(figure)

    figure, axes = plt.subplots(2, 2, figsize=(10.5, 7), sharex=True, sharey=True, layout="constrained")
    figure.suptitle("Distribution of LLM judge scores before and after fine-tuning")
    axes[0, 0].legend(handles, LABELS, loc="upper left", frameon=False)
    for ax, role in zip(axes.flat, ROLES):
        ax.set(title=role.title(), xticks=range(1, 6), xlim=(0.55, 5.45), ylim=(0, 108))
        if role in unavailable:
            ax.text(0.5, 0.50, "No valid Baseline / Fine-Tuned pair", transform=ax.transAxes,
                    ha="center", color="#55616B")
            continue
        pair = scores[role]
        for side, (group, color) in enumerate(zip(pair, COLORS)):
            counts = Counter(group)
            values = [100 * counts[score] / len(group) for score in range(1, 6)]
            bars = ax.bar([score + (side - 0.5) * width for score in range(1, 6)], values, width, color=color)
            ax.bar_label(bars, labels=[str(counts[score]) if counts[score] else "" for score in range(1, 6)],
                         padding=2, fontsize=8)
        ax.set_title(f"{role.title()} (n={len(pair[0])} per model)")
        ax.grid(axis="y", alpha=0.22)
        ax.set_axisbelow(True)
    figure.supxlabel("Score (bar labels show case counts)")
    figure.supylabel("Share of cases (%)")
    figure.savefig(output / "judge-score-distributions.png", dpi=180)
    plt.close(figure)

    figure, ax = plt.subplots(figsize=(10, 5.2), layout="constrained")
    for index, role in enumerate(ROLES):
        if role not in checklists:
            ax.text(index, 4, "No valid pair", ha="center", color="#55616B", fontsize=9)
            continue
        for side, ((fulfilled, total), color) in enumerate(zip(checklists[role], COLORS)):
            percent = 100 * fulfilled / total
            bars = ax.bar(index + (side - 0.5) * width, percent, width, color=color)
            ax.bar_label(bars, labels=[f"{percent:.1f}%\n{fulfilled}/{total}"], padding=3, fontsize=9)
    ax.set(title="Required checklist items fulfilled before and after fine-tuning",
           ylabel="Required items fulfilled (%)", ylim=(0, 119), xlim=(-0.50, len(ROLES) - 0.50))
    ax.set_xlabel("Bar labels show fulfilled items / total required items across all test cases.\n"
                  "Example: 181/238 means 181 of 238 required items were fulfilled (76.1%).", labelpad=12)
    ax.set_xticks(range(len(ROLES)), [role.title() for role in ROLES])
    ax.set_yticks(range(0, 101, 20))
    ax.legend(handles, LABELS, loc="upper right", frameon=False)
    ax.grid(axis="y", alpha=0.22)
    ax.set_axisbelow(True)
    figure.savefig(output / "judge-checklist-before-after.png", dpi=180)
    plt.close(figure)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("judge_dir", type=Path, help="Completed run with metrics.json and judgments.jsonl")
    parser.add_argument("--reviewer-judge-dir", type=Path, help="Optional corrected judge run for reviewer")
    parser.add_argument("--output", type=Path, help="PNG directory (default: eda under judge_dir)")
    args = parser.parse_args()
    try:
        metadata, judgments = load_run(args.judge_dir)
        reviewer = (metadata, judgments)
        if args.reviewer_judge_dir is not None:
            reviewer = load_run(args.reviewer_judge_dir)
            if any(metadata.get(key) != reviewer[0].get(key) for key in CONFIG_KEYS):
                raise ValueError("Reviewer judge model or rubric differs from the original run")
        scores, checklists, unavailable = {}, {}, {}
        for role in ROLES:
            try:
                run = reviewer if role == "reviewer" else (metadata, judgments)
                scores[role], checklists[role] = role_scores(role, *run)
            except ValueError as exc:
                unavailable[role] = str(exc)
                print(f"{role}: excluded ({exc})")
                continue
            base, candidate = scores[role]
            print(f"{role}: n={len(base)} | {mean(base):.2f} -> {mean(candidate):.2f}")
        if not scores:
            raise ValueError("No valid role comparisons found")
        output = args.output or args.judge_dir / "eda"
        output.mkdir(parents=True, exist_ok=True)
        draw_charts(scores, checklists, unavailable, output)
    except (OSError, KeyError, ValueError) as exc:
        parser.exit(1, f"EDA failed: {exc}\n")
    print(f"Charts saved to {output.resolve()}")


if __name__ == "__main__":
    main()
