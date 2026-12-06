"""Fit and evaluate the recommended follow-up action."""

from .run import main
from .train.fit import fit as fit_role


def score_example(expected, predicted):
    action = (predicted or {}).get("follow_up")
    investigate = expected["follow_up"] == "investigate"
    return {
        "investigation_cases": int(investigate),
        "missed_investigations": int(investigate and action != "investigate"),
        "unnecessary_investigations": int(not investigate and action == "investigate"),
        "follow_up_correct": int(action == expected["follow_up"]),
    }


if __name__ == "__main__":
    main("responder", score_example=score_example, fit_role=fit_role)
