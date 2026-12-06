"""Fit and evaluate the risk detector."""

from .run import main
from .train.fit import fit as fit_role


def score_example(expected, predicted):
    observed = (predicted or {}).get("suspect")
    return {
        "risk_cases": int(expected["suspect"]),
        "risk_misses": int(expected["suspect"] and observed is not True),
        "normal_false_alerts": int(not expected["suspect"] and observed is True),
    }


if __name__ == "__main__":
    main("detector", score_example=score_example, fit_role=fit_role)
