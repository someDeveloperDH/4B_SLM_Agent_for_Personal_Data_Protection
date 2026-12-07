"""Review saved responder answers with partial credit for required steps."""

import argparse
from collections import Counter
import json
from pathlib import Path

from Defender.model_protocols import extract_json_object

from .metrics import rate


class PartialItemMetrics:
    def __init__(self):
        self.totals = Counter()
        self.raw_output = None

    def completion(self, text, _generation):
        self.raw_output = text

    def on_retry(self, _error):
        self.raw_output = None

    def record(self, row, predicted):
        text = self.raw_output
        self.raw_output = None
        if "items" not in row["chosen"]:
            return None
        artifact = predicted
        if artifact is None and text is not None:
            try:
                artifact = extract_json_object(text)
            except json.JSONDecodeError:
                pass
        scores = compare_items(row["chosen"], artifact or {})
        self.totals.update({key: value for key, value in scores.items() if type(value) is int})
        return scores

    def metrics(self):
        if not self.totals:
            return {}
        return {"partial_item_match": rate(self.totals["matched_steps"], self.totals["required"]),
                "partial_item_exact_citations": rate(self.totals["steps_with_exact_citations"], self.totals["required"]),
                "partial_citation_recall": rate(self.totals["matched_citations"], self.totals["required_citations"])}


def compare_items(expected, output, *, steps_only=False):
    required = {(item["section"], item["fact"]): set(item["evidence_ids"]) for item in expected["items"]}
    proposed = {}
    items = output.get("items")
    if isinstance(items, list):
        for item in items:
            if not isinstance(item, dict) or not all(isinstance(item.get(key), str) for key in ("section", "fact")):
                continue
            if steps_only and item["section"] != "step":
                continue
            refs = item.get("evidence_ids")
            ids = {ref for ref in refs if isinstance(ref, str)} if isinstance(refs, list) else set()
            proposed.setdefault((item["section"], item["fact"]), ids)

    matched = required.keys() & proposed.keys()
    return {
        "required": len(required),
        "matched_steps": len(matched),
        "steps_with_exact_citations": sum(required[fact] == proposed[fact] for fact in matched),
        "matched_citations": sum(len(required[fact] & proposed[fact]) for fact in matched),
        "required_citations": sum(len(ids) for ids in required.values()),
        "extra_steps": sorted(proposed.keys() - required.keys()),
        "missing_steps": sorted(required.keys() - proposed.keys()),
    }


def compare_steps(expected, output):
    result = compare_items(expected, output, steps_only=True)
    for key in ("extra_steps", "missing_steps"):
        result[key] = [fact for _, fact in result[key]]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", type=Path, help="Saved responder cases.jsonl")
    parser.add_argument("--limit", type=int, default=5)
    args = parser.parse_args()
    if args.limit < 1:
        parser.error("--limit must be positive.")
    with args.cases.open(encoding="utf-8") as stream:
        from itertools import islice

        for line in islice(stream, args.limit):
            row = json.loads(line)
            expected = row["expected"]
            if not row["example_id"].startswith("responder-"):
                parser.error("Provide cases from the responder evaluation.")
            try:
                output = extract_json_object(row.get("raw_output", ""))
            except json.JSONDecodeError:
                print(json.dumps({"example_id": row["example_id"], "status": "unscorable_json"}))
                continue
            result = compare_steps(expected, output)
            print(json.dumps({"example_id": row["example_id"], "strict_match": row["status"] == "pass",
                              **result}, ensure_ascii=False))


if __name__ == "__main__":
    main()
