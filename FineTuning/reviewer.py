"""Fit and evaluate independent review of proposed reports."""

from .run import main
from .train.fit import fit as fit_role


def score_example(expected, predicted):
    predicted = predicted or {}
    approved = predicted.get("approve")
    return {
        "reports_requiring_rejection": int(not expected["approve"]),
        "correct_rejections": int(not expected["approve"] and approved is False),
        "incorrect_approvals": int(not expected["approve"] and approved is True),
        "incorrect_rejections": int(expected["approve"] and approved is False),
        "analysis_summary_correct": int(predicted.get("analysis_summary") == expected.get("analysis_summary")),
        "next_steps_correct": int(predicted.get("next_steps") == expected.get("next_steps")),
    }


if __name__ == "__main__":
    main("reviewer", score_example=score_example, fit_role=fit_role)
