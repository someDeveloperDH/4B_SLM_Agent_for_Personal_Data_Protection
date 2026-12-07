"""Write one CSV row per test answer, with both output text and its scores."""

import csv
import json


def case_result(row, predicted, stage, error, correct, scores):
    return {"example_id": row["example_id"], "input": row["input"], "expected": row["chosen"],
            "parsed_output": predicted, "evaluation_stage": stage if error is not None else "scored",
            "status": ("pass" if correct else "content_mismatch") if error is None else type(error).__name__,
            "error": {"type": type(error).__name__, "message": str(error)} if error is not None else None,
            "scores": scores}


def json_cell(value):
    return "" if value is None else json.dumps(value, ensure_ascii=False)


def write_test_cases(path, role, version, records):
    score_keys = sorted({key for row in records for key in row.get("scores", {})})
    partial_keys = sorted({key for row in records for key in row.get("partial_items", {})
                           if type(row["partial_items"][key]) is int})
    with path.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["role", "model_version", "split", "example_id", "input", "expected_answer",
                         "model_raw_answer", "model_parsed_answer", "status", "evaluation_stage", "error",
                         "generation", "first_attempt", "case_scores", "partial_items",
                         *(f"score_{key}" for key in score_keys), *(f"partial_{key}" for key in partial_keys)])
        for row in records:
            scores, partial = row.get("scores", {}), row.get("partial_items", {})
            raw = row.get("raw_output", "")
            if raw.lstrip().startswith(("=", "+", "-", "@")) or raw.startswith(("\t", "\r", "\n")):
                raw = "'" + raw
            writer.writerow([role, version, "test", row["example_id"], json_cell(row["input"]),
                             json_cell(row["expected"]), raw, json_cell(row.get("parsed_output")),
                             row["status"], row.get("evaluation_stage", ""), json_cell(row.get("error")),
                             json_cell(row.get("generation")), json_cell(row.get("first_attempt")),
                             json_cell(scores), json_cell(partial) if partial else "",
                             *(scores.get(key, "") for key in score_keys), *(partial.get(key, "") for key in partial_keys)])
