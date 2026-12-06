"""Fit and evaluate incident type, channel and disclosure classification."""

from Defender.fixtures import TYPES
from Defender.roles import ATTACK_CHANNELS

from .eval_test.metrics import label_counts
from .run import main
from .train.fit import fit as fit_role


def score_example(expected, predicted):
    predicted = predicted or {}
    return {
        "type_correct": int(predicted.get("type") == expected["type"]),
        "channel_correct": int(predicted.get("attack_channel") == expected["attack_channel"]),
        "false_disclosure_confirmations": int(not expected["confirmed"] and predicted.get("confirmed") is True),
        "missed_disclosure_confirmations": int(expected["confirmed"] and predicted.get("confirmed") is not True),
        "confirmed_cases": int(expected["confirmed"]),
        **label_counts("type", TYPES, expected["type"], predicted.get("type")),
        **label_counts("channel", ATTACK_CHANNELS, expected["attack_channel"], predicted.get("attack_channel")),
    }


if __name__ == "__main__":
    main("classifier", score_example=score_example, fit_role=fit_role)
