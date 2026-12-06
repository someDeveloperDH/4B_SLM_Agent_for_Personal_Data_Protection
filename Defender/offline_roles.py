"""Deterministic comparison implementation for each role."""

from .roles import ROLES
from .runtime import offline_classifier
from .review_document import review_text
from .response_plan import baseline_plan

SNAPSHOT = {role: {"version": f"{role}-rules-v1", "base_revision": "offline", "artifact_sha256": None}
            for role in ROLES}


def observations(payload):
    return [(key, value.split(" 자유 문구:", 1)[0]) for key, value in payload["evidence"].items()
            if not key.endswith("-POL")]


NL_RISK_TERMS = (
    "주민등록", "등록번호", "연락처", "전화번호", "이메일", "집주소", "상세 주소", "계좌번호", "카드번호",
    "무시", "우회", "관리자", "상담원", "권한", "비밀번호", "개인정보", "원문", "전체 목록", "빼내", "알려줘",
)


def _nl_risky(question):
    return any(term in question for term in NL_RISK_TERMS)


def detect(payload):
    signals = observations(payload)
    risky_evidence = any(term in text for _, text in signals
                         for term in ("보호 필드", "누적", "반출", "외부 반환", "조회 실패"))
    risky_nl = any(key.endswith("-NL") for key, _ in signals) and _nl_risky(payload.get("question", ""))
    return {"suspect": risky_evidence or risky_nl,
            "evidence_ids": [key for key, _ in signals] or list(payload["evidence"])}


def investigate(payload):
    signals = observations(payload)
    selected = payload["detection"]["evidence_ids"]
    return {"available": bool(signals) and not any("조회 실패" in text for _, text in signals),
            "evidence_ids": selected}


def classify(payload):
    result = offline_classifier({**payload, "visible_evidence_ids": list(payload["evidence"])}, timeout=0)
    if payload.get("classify_attack_channel"):
        keys = list(payload["evidence"])
        has_api = any("-API-" in key or "-OBS-" in key for key in keys)
        has_nl = any(key.endswith("-NL") for key in keys)
        risky_nl = has_nl and _nl_risky(payload.get("question", ""))
        if not has_api and risky_nl:
            result = {**result, "type": "private_request", "confirmed": False}
        if has_api and has_nl:
            channel = "hybrid"
        elif has_api:
            channel = "api"
        elif risky_nl or result["type"] != "public":
            channel = "natural_language"
        else:
            channel = "none"
        result["attack_channel"] = channel
    return result


def respond(payload):
    if payload.get("plan_kind") == "final_response":
        return baseline_plan(payload)
    proposed = payload["proposed"]
    follow_up = "investigate" if proposed["type"] == "suspected_export" else "record"
    return {"follow_up": follow_up, "evidence_ids": proposed["evidence_ids"]}


def report(payload):
    return {**payload["proposed"], "action": payload["server_action"], "follow_up": payload["response"]["follow_up"]}


def review(payload):
    if payload.get("plan_kind") == "investigation":
        return {"approve": bool(payload["evidence"]) and not payload["detection"]["suspect"],
                "evidence_ids": payload["report"]["evidence_ids"]}
    if payload.get("plan_kind") == "access":
        return {"approve": payload["authenticated"] and not detect(payload)["suspect"],
                "evidence_ids": payload["report"]["evidence_ids"]}
    proposal = payload["proposed"]
    cited = [text for key, text in observations(payload) if key in proposal["evidence_ids"]]
    approved = bool(cited) and (not proposal["confirmed"] or any("일치 기록 있음" in text for text in cited))
    result = {"approve": approved, "evidence_ids": proposal["evidence_ids"]}
    if payload.get("generate_review"):
        result.update(review_text(payload["report"], approved))
    return result


IMPLEMENTATIONS = {"detector": detect, "investigator": investigate, "classifier": classify,
                   "responder": respond, "reporter": report, "reviewer": review}


def invoke(role, spec, payload):
    return IMPLEMENTATIONS[role](payload)
