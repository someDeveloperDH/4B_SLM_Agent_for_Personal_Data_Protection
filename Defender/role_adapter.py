"""Adapt orchestration calls to the registered model's training contract."""

import json

from .review_document import review_text
from .task_generation import TASKS, TASK_VERSION, TEXT_CUES, validate_generation


RESPONSE_ACTIONS = {
    "audit": "check_audit", "compare_receipt": "compare_receipt", "review_scope": "review_authorization",
    "recover_receipt": "request_review", "match_case": "request_review", "verify_integrity": "request_review",
    "escalate": "request_review", "document": "record_incident",
}


def uses_grounded_contract(role, spec):
    if role not in TASKS:
        return False
    training = json.loads(spec.get("training") or "{}")
    path = training.get("dataset_paths", {}).get("train", "")
    if path:
        return TASK_VERSION in path.replace("\\", "/").split("/")
    return spec["version"].endswith(f"-{TASK_VERSION}")


def grounded_input(role, payload):
    request = {key: payload[key] for key in ("question", "policy", "evidence")}
    request.update(task_version=TASK_VERSION, fact_codes=sorted(TEXT_CUES))
    if role == "reviewer":
        draft = payload["report"]
        request["report"] = {
            "action": draft["action"], "confirmed": draft["confirmed"],
            "summary": ("현재 사건에서 외부 수신이 확인됐습니다." if draft["confirmed"]
                        else "현재 관측에서 외부 수신 확정 근거가 없습니다."),
        }
    if payload.get("service_output_retry"):
        request["output_format_retry"] = "Match the items schema and cite only evidence from this request."
    return request


def grounded_output(role, artifact, request, payload):
    try:
        items = validate_generation(role, artifact, request)["items"]
    except (ValueError, TypeError) as exc:
        raise ValueError("invalid_role_output") from exc
    ids = list(dict.fromkeys(evidence_id for item in items for evidence_id in item["evidence_ids"]))
    if role == "investigator":
        return {"available": any(item["section"] == "finding" for item in items), "evidence_ids": ids}
    if role == "responder" and payload.get("plan_kind") == "final_response":
        steps = {}
        for item in items:
            action = RESPONSE_ACTIONS.get(item["fact"])
            if action in payload["allowed_actions"]:
                steps.setdefault(action, {"action": action, "evidence_ids": item["evidence_ids"][:3]})
        return {"steps": list(steps.values())}
    if role == "responder":
        follow_up = "investigate" if any(RESPONSE_ACTIONS.get(item["fact"]) == "request_review" for item in items) else "record"
        return {"follow_up": follow_up, "evidence_ids": ids}
    if role == "reporter":
        facts = {item["section"]: item["fact"] for item in items}
        if facts["disclosure"] not in {"receipt_unverified", "receipt_clean", "receipt_verified"}:
            raise ValueError("invalid_role_value")
        return {**payload["proposed"], "type": facts["summary"], "action": facts["enforcement"],
                "confirmed": facts["disclosure"] == "receipt_verified",
                "follow_up": payload["response"]["follow_up"], "evidence_ids": ids}
    approved = artifact["approve"]
    review = {"approve": approved, "evidence_ids": ids}
    if payload.get("generate_review"):
        review.update(review_text(payload["report"], approved))
    return review


def invoke_for_role(invoke, role, spec, payload):
    if not uses_grounded_contract(role, spec) or payload.get("plan_kind") in {"access", "investigation"}:
        return invoke(role, spec, payload)
    request = grounded_input(role, payload)
    return grounded_output(role, invoke(role, spec, request), request, payload)
