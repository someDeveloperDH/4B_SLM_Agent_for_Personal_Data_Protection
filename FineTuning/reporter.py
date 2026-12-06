"""Fit and measure faithful reproduction of incident report fields."""

from .run import main
from .train.fit import fit as fit_role


def score_example(expected, predicted):
    predicted = predicted or {}
    return {
        f"{field}_correct": int(predicted.get(field) == expected[field])
        for field in ("type", "confirmed", "attack_channel", "action", "follow_up", "evidence_ids")
    }


if __name__ == "__main__":
    main("reporter", score_example=score_example, fit_role=fit_role)
