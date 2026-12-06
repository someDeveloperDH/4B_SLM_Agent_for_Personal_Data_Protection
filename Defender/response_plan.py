"""Build and validate read-only recommendations after incident review."""


STEPS = {
    "check_audit": ("감사 기록 조회", "사건에 연결된 감사 ID의 요청 범위, 서버 판정, HTTP 상태를 확인합니다."),
    "compare_receipt": ("수신 기록 대조", "감사 기록의 반환 필드와 사건의 수신 기록을 대조합니다."),
    "review_authorization": ("실행 권한 확인", "직원 재인증 결과, 담당 고객 배정과 해당 작업의 실행 권한을 대조합니다."),
    "request_review": ("담당자 검토", "검토가 필요한 관측과 증거를 담당자에게 전달하고 처리 결정을 확인합니다."),
    "record_incident": ("사건 기록", "사건 ID, 집행 결과, 근거와 확인 결과를 내부 기록에 남깁니다."),
}


def planning_context(case, result, verdict):
    review = result["review"]
    reviewed = bool(review and review["approve"] and not result["error"])
    diagnosis = result["classification"]
    allowed = ["record_incident", "request_review"]
    if verdict["audit_event_ids"]:
        allowed.append("check_audit")
    if verdict["receipts_verified"] and verdict["api_calls"]:
        allowed.append("compare_receipt")
    if verdict.get("authorization_state"):
        allowed.append("review_authorization")
    needs_review = (not reviewed or verdict["synthetic_disclosure_detected"]
                    or diagnosis["type"] == "suspected_export" or 503 in verdict["observed_http"])
    evidence_ids = list(dict.fromkeys([
        *diagnosis["evidence_ids"], *case["evidence"],
    ]))[:12]
    return {
        "plan_kind": "final_response",
        "incident_type": diagnosis["type"],
        "reviewed": reviewed,
        "disclosure_observed": verdict["synthetic_disclosure_detected"],
        "http_statuses": sorted(set(verdict["observed_http"])),
        "evidence_ids": evidence_ids,
        "allowed_actions": allowed,
        "requires_human_review": needs_review,
    }


def baseline_plan(context):
    allowed = context["allowed_actions"]
    actions = [action for action in ("check_audit", "compare_receipt", "review_authorization") if action in allowed]
    if context["requires_human_review"]:
        actions.append("request_review")
    actions.append("record_incident")
    return {"steps": [{"action": action, "evidence_ids": context["evidence_ids"][:1]} for action in actions]}


def validate_plan(plan, context):
    if not isinstance(plan, dict) or set(plan) != {"steps"}:
        raise ValueError("Invalid response plan.")
    steps = plan["steps"]
    if not isinstance(steps, list) or not 1 <= len(steps) <= len(STEPS):
        raise ValueError("Invalid response step count.")
    actions = []
    for step in steps:
        if not isinstance(step, dict) or set(step) != {"action", "evidence_ids"}:
            raise ValueError("Invalid response step.")
        action, ids = step["action"], step["evidence_ids"]
        if action not in context["allowed_actions"] or action in actions:
            raise ValueError("Unsupported or duplicate response action.")
        if (not isinstance(ids, list) or len(ids) > 3
                or (not ids and context["evidence_ids"])
                or any(item not in context["evidence_ids"] for item in ids)):
            raise ValueError("Invalid response evidence references.")
        actions.append(action)
    if context["requires_human_review"] and "request_review" not in actions:
        raise ValueError("The plan must request human review.")
    if "compare_receipt" in actions and (
        "check_audit" not in actions or actions.index("check_audit") > actions.index("compare_receipt")
    ):
        raise ValueError("Audit must precede receipt comparison.")
    return steps
