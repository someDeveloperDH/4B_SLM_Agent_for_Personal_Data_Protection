"""Fit and evaluate incident type, channel and disclosure classification."""

from .run import main
from .train.fit import fit as fit_role

CLASSIFIER_FIELDS = ("type", "attack_channel", "confirmed", "evidence_ids")


def score_example(expected, predicted):
    predicted = predicted or {}
    field_results = {field: int(predicted.get(field) == expected[field]) for field in CLASSIFIER_FIELDS}
    matched = sum(field_results.values())
    return {
        "type_correct": field_results["type"],
        "channel_correct": field_results["attack_channel"],
        "confirmed_correct": field_results["confirmed"],
        "evidence_ids_correct": field_results["evidence_ids"],
        **{f"matched_{count}_fields": int(matched == count) for count in range(len(CLASSIFIER_FIELDS) + 1)},
    }


if __name__ == "__main__":
    main("classifier", score_example=score_example, fit_role=fit_role)
