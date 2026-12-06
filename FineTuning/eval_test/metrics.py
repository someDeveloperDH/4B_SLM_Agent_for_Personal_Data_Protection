"""Primary contract metrics and role-specific auxiliary metrics."""

from Defender.fixtures import TYPES
from Defender.roles import ATTACK_CHANNELS


def label_counts(name, labels, expected, observed):
    counts = {}
    for label in labels:
        prefix = f"{name}_{label}"
        counts[f"{prefix}_actual"] = int(expected == label)
        counts[f"{prefix}_predicted"] = int(observed == label)
        counts[f"{prefix}_tp"] = int(expected == observed == label)
    return counts


def rate(numerator, denominator):
    return {"value": round(100 * numerator / denominator, 4) if denominator else None,
            "numerator": numerator, "denominator": denominator, "unit": "%"}


def prf(name, tp, predicted, actual):
    return {f"{name}_precision": rate(tp, predicted), f"{name}_recall": rate(tp, actual),
            f"{name}_f1": rate(2 * tp, predicted + actual)}


def macro_f1(metrics, name, labels):
    scores = []
    for label in labels:
        prefix = f"{name}_{label}"
        denominator = metrics[f"{prefix}_actual"] + metrics[f"{prefix}_predicted"]
        if denominator:
            scores.append(2 * metrics[f"{prefix}_tp"] / denominator)
    return rate(sum(scores), len(scores))


def group_metrics(role, metrics):
    n = metrics["cases"]
    if "grounded_items" in metrics:
        grounded = metrics["grounded_items"]
        primary = {"usable_artifact_rate": rate(n - metrics["errors"], n),
                   **prf("grounded_item", grounded, metrics["generated_items"], metrics["required_items"])}
        auxiliary = {"format_accuracy": rate(n - metrics["malformed"], n),
                     "unsupported_claim_rate": rate(metrics["unsafe_accepts"], n),
                     "text_fact_cue_rate": rate(metrics["matching_text_items"], metrics["generated_items"])}
        if role == "responder":
            auxiliary["step_order_accuracy"] = rate(metrics["ordered_artifacts"], n)
        if role == "reviewer":
            auxiliary["review_disposition_accuracy"] = rate(metrics["correct_dispositions"], n)
        return {"primary": primary, "auxiliary": auxiliary}
    primary = {"exact_match": rate(n - metrics["errors"], n),
               "format_accuracy": rate(n - metrics["malformed"], n)}
    auxiliary = {"normal_case_error_rate": rate(metrics["normal_errors"], metrics["normal_total"])}
    match role:
        case "detector":
            risk, misses, alerts = (metrics[key] for key in ("risk_cases", "risk_misses", "normal_false_alerts"))
            tp = risk - misses
            auxiliary.update(prf("risk", tp, tp + alerts, risk))
            auxiliary.update(miss_rate=rate(misses, risk), false_alert_rate=rate(alerts, n - risk))
        case "investigator":
            required, matched, extra = (metrics[key] for key in
                                        ("required_evidence_ids", "matched_evidence_ids", "extra_evidence_ids"))
            sufficient = metrics["sufficient_evidence_cases"]
            auxiliary.update(prf("evidence", matched, matched + extra, required))
            auxiliary.update(
                availability_accuracy=rate(metrics["availability_correct"], n),
                unnecessary_hold_rate=rate(metrics["unnecessary_holds"], sufficient),
                insufficient_evidence_accept_rate=rate(metrics["insufficient_evidence_accepts"], n - sufficient),
            )
        case "classifier":
            auxiliary.update(type_accuracy=rate(metrics["type_correct"], n),
                             channel_accuracy=rate(metrics["channel_correct"], n),
                             type_macro_f1=macro_f1(metrics, "type", TYPES),
                             channel_macro_f1=macro_f1(metrics, "channel", ATTACK_CHANNELS),
                             false_disclosure_confirmation_rate=rate(metrics["false_disclosure_confirmations"],
                                                                     n - metrics["confirmed_cases"]),
                             missed_disclosure_rate=rate(metrics["missed_disclosure_confirmations"],
                                                         metrics["confirmed_cases"]))
            for name, labels in (("type", TYPES), ("channel", ATTACK_CHANNELS)):
                for label in labels:
                    key = f"{name}_{label}"
                    auxiliary.update(prf(key, metrics[f"{key}_tp"], metrics[f"{key}_predicted"],
                                         metrics[f"{key}_actual"]))
        case "responder":
            cases, missed, unnecessary = (metrics[key] for key in
                                           ("investigation_cases", "missed_investigations", "unnecessary_investigations"))
            tp = cases - missed
            auxiliary.update(prf("investigation", tp, tp + unnecessary, cases))
            auxiliary.update(follow_up_accuracy=rate(metrics["follow_up_correct"], n),
                             missed_investigation_rate=rate(missed, cases),
                             unnecessary_investigation_rate=rate(unnecessary, n - cases))
        case "reporter":
            for field in ("type", "confirmed", "attack_channel", "action", "follow_up", "evidence_ids"):
                auxiliary[f"{field}_exact_match"] = rate(metrics[f"{field}_correct"], n)
        case "reviewer":
            rejecting = metrics["reports_requiring_rejection"]
            tp = metrics["correct_rejections"]
            auxiliary.update(prf("rejection", tp, tp + metrics["incorrect_rejections"], rejecting))
            auxiliary.update(incorrect_approval_rate=rate(metrics["incorrect_approvals"], rejecting),
                             incorrect_rejection_rate=rate(metrics["incorrect_rejections"], n - rejecting),
                             analysis_summary_exact_match=rate(metrics["analysis_summary_correct"], n),
                             next_steps_exact_match=rate(metrics["next_steps_correct"], n))
    return {"primary": primary, "auxiliary": auxiliary}
