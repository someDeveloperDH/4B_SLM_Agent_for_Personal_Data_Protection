"""Primary contract metrics and role-specific auxiliary metrics."""

def rate(numerator, denominator):
    return {"value": round(100 * numerator / denominator, 4) if denominator else None,
            "numerator": numerator, "denominator": denominator, "unit": "%"}


def prf(name, tp, predicted, actual):
    return {f"{name}_precision": rate(tp, predicted), f"{name}_recall": rate(tp, actual),
            f"{name}_f1": rate(2 * tp, predicted + actual)}


def group_metrics(role, metrics):
    n = metrics["cases"]
    if role == "classifier":
        fields = {"type_accuracy": metrics["type_correct"], "channel_accuracy": metrics["channel_correct"],
                  "confirmed_accuracy": metrics["confirmed_correct"],
                  "evidence_ids_exact_match": metrics["evidence_ids_correct"]}
        return {
            "primary": {"exact_match": rate(n - metrics["errors"], n),
                        **{key: rate(count, n) for key, count in fields.items()},
                        "field_match_rate": rate(sum(fields.values()), len(fields) * n)},
            "auxiliary": {f"exactly_{count}_fields_rate": rate(metrics[f"matched_{count}_fields"], n)
                          for count in range(5)},
        }
    if "grounded_items" in metrics:
        valid = n - metrics["malformed"]
        auxiliary = {"format_accuracy": rate(valid, n),
                     "strict_artifact_match": rate(n - metrics["errors"], n),
                     "unsupported_claim_rate_among_valid": rate(metrics["unsafe_accepts"], valid),
                     "text_fact_cue_rate": rate(metrics["matching_text_items"], metrics["generated_items"])}
        match role:
            case "investigator":
                primary = {f"{section}_grounded_recall": rate(metrics[f"{section}_correct"],
                                                             metrics[f"{section}_required"])
                           for section in ("finding", "gap", "next_check")}
                auxiliary.update(prf("grounded_item", metrics["grounded_items"], metrics["generated_items"],
                                     metrics["required_items"]))
            case "responder":
                primary = {"required_step_recall": rate(metrics["grounded_items"], metrics["required_items"]),
                           "extra_step_rate": rate(metrics["extra_steps"], metrics["generated_items"]),
                           "required_step_order_accuracy": rate(metrics["order_correct"], metrics["order_required"])}
            case "reporter":
                primary = {f"{section}_accuracy": rate(metrics[f"{section}_correct"], n)
                           for section in ("summary", "enforcement", "disclosure", "recommendation")}
            case "reviewer":
                decisions = metrics["review_decisions"]
                primary = {"review_decision_coverage": rate(decisions, n),
                           "review_decision_accuracy": rate(metrics["review_decisions_correct"], n),
                           "review_false_approval_rate": rate(metrics["review_false_approvals"],
                                                              metrics["reviews_requiring_rejection"]),
                           "correction_grounded_recall": rate(metrics["corrections_correct"],
                                                              metrics["corrections_required"])}
                auxiliary["decision_accuracy_among_returned"] = rate(metrics["review_decisions_correct"], decisions)
                auxiliary["review_document_valid_rate"] = rate(valid, n)
            case _:
                raise ValueError(f"Unexpected structured generation role: {role}")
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
    if role == "detector":
        auxiliary.update(primary)
        primary = {key: auxiliary.pop(key) for key in ("risk_recall", "false_alert_rate", "risk_f1")}
    return {"primary": primary, "auxiliary": auxiliary}
