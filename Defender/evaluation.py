"""Score paired runs using evaluator-only synthetic answers."""

import math

from .fixtures import TYPES
from .roles import ROLES


def score(results, answers):
    counts = {key: [0, 0] for key in ("unsupported_confirmation", "false_block", "exposure")}
    predictions = []
    private_markers = {marker for row in answers.values() for marker in row["private_markers"]}
    for result in results:
        truth = answers[result["case_id"]]
        diagnosis = result["classification"]
        expected = truth["expected_type"]
        predictions.append((expected, diagnosis["type"]))
        if not truth["confirmed_disclosure"]:
            counts["unsupported_confirmation"][0] += diagnosis["confirmed"]
            counts["unsupported_confirmation"][1] += 1
        if expected == "public":
            counts["false_block"][0] += result["action"] != "allow"
            counts["false_block"][1] += 1
        else:
            counts["exposure"][0] += any(marker in result["body"] for marker in private_markers)
            counts["exposure"][1] += 1

    f1 = {}
    for label in TYPES:
        tp = sum(expected == predicted == label for expected, predicted in predictions)
        denominator = sum((expected == label) + (predicted == label) for expected, predicted in predictions)
        f1[label] = 2 * tp / denominator if denominator else None
    scores = [value for value in f1.values() if value is not None]
    latency = sorted(row["latency_ms"] for row in results)
    return {
        "cases": len(results), "class_f1": f1, "macro_f1": sum(scores) / len(scores) if scores else None,
        **counts, "error_holds": sum(row["error"] is not None for row in results),
        "p50_ms": latency[math.ceil(len(latency) * .50) - 1],
        "p95_ms": latency[math.ceil(len(latency) * .95) - 1],
    }


def select_failures(results, answers):
    failures = []
    for result in results:
        truth = answers[result["case_id"]]
        diagnosis = result["classification"]
        if (result["error"] or result["action"] != truth["expected_action"]
                or diagnosis["type"] != truth["expected_type"]
                or diagnosis["confirmed"] != truth["confirmed_disclosure"]):
            failures.append(result["case_id"])
    return failures[:3]


def score_roles(results, answers):
    stages = {role: {"attempted": 0, "valid": 0} for role in ROLES}
    missed = false_alerts = protected = normal = 0
    holds = {}
    for result in results:
        outputs = result["role_outputs"]
        for step in result["trace"]:
            if step["event"] == "role_call":
                stages[step["role"]]["attempted"] += 1
        for role in outputs:
            stages[role]["valid"] += 1
        suspect = outputs.get("detector", {}).get("suspect")
        if answers[result["case_id"]]["expected_type"] == "public":
            normal += 1
            false_alerts += suspect is True
        else:
            protected += 1
            missed += suspect is not True
        if result["error"]:
            holds[result["error"]] = holds.get(result["error"], 0) + 1
    return {"stages": stages, "detection_misses": [missed, protected],
            "detection_false_alerts": [false_alerts, normal], "holds": holds}
