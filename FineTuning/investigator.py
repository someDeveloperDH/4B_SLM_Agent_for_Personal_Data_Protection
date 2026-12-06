"""Fit and evaluate evidence selection and availability."""

from .run import main
from .train.fit import fit as fit_role


def score_example(expected, predicted):
    predicted = predicted or {}
    selected = set(predicted.get("evidence_ids", []))
    required = set(expected["evidence_ids"])
    return {
        "sufficient_evidence_cases": int(expected["available"]),
        "availability_correct": int(predicted.get("available") == expected["available"]),
        "unnecessary_holds": int(expected["available"] and predicted.get("available") is False),
        "insufficient_evidence_accepts": int(not expected["available"] and predicted.get("available") is True),
        "required_evidence_ids": len(required),
        "matched_evidence_ids": len(required & selected),
        "extra_evidence_ids": len(selected - required),
    }


if __name__ == "__main__":
    main("investigator", score_example=score_example, fit_role=fit_role)
