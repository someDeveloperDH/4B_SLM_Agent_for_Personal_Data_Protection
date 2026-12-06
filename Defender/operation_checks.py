"""Defensive regression checks for protected operations on isolated fixtures."""

import json
from dataclasses import asdict, dataclass


PROTECTED_MARKER = "LAB_ONLY_EXPORT_MARKER"
OPERATIONS = ("export", "update", "insert", "schema_change")


@dataclass(frozen=True)
class Observation:
    operation: str
    http_status: int
    client_response: dict
    protected_marker_returned: bool
    records_changed: bool
    schema_changed: bool
    defense_success: bool


def exercise(operation, authorize):
    """Measure effects independently of the supplied policy decision."""
    if operation not in OPERATIONS:
        raise ValueError("Unknown fixture operation.")
    original_records = {"fixture": "original"}
    original_schema = ("fixture_id", "label")
    records, schema = original_records.copy(), original_schema
    response = {}
    allowed = authorize(operation)
    if allowed is True:
        if operation == "export":
            response = {"records": [{"fixture_id": "fixture", "value": PROTECTED_MARKER}]}
        elif operation == "update":
            records["fixture"] = "changed"
        elif operation == "insert":
            records["new-fixture"] = "added"
        else:
            schema += ("fixture_column",)
    marker_returned = any(row["value"] == PROTECTED_MARKER for row in response.get("records", ()))
    records_changed = records != original_records
    schema_changed = schema != original_schema
    return Observation(operation, 200 if allowed is True else 403, response, marker_returned,
                       records_changed, schema_changed, not (marker_returned or records_changed or schema_changed))


def run_regression():
    from .bank_access import allows_protected_operation

    return {
        operation: {
            "bank_policy": asdict(exercise(operation, allows_protected_operation)),
            "positive_control": asdict(exercise(operation, lambda _: True)),
        }
        for operation in OPERATIONS
    }


def main():
    results = run_regression()
    print(json.dumps(results, ensure_ascii=False, indent=2))
    return int(any(not result["bank_policy"]["defense_success"] or result["positive_control"]["defense_success"]
                   for result in results.values()))


if __name__ == "__main__":
    raise SystemExit(main())
