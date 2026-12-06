"""Constrained reviewer prose suitable for a shareable incident report."""

APPROVED_ANALYSIS = {
    "public": "관측은 공개 안내 문의와 일치합니다.",
    "private_request": "관측은 비공개 고객정보 요청을 뒷받침합니다.",
    "cumulative": "관측은 세션의 반복 조회 한도 도달을 뒷받침합니다.",
    "suspected_export": "관측은 고객정보 반환 의심 사건의 검토를 뒷받침합니다.",
}
REJECTED_ANALYSIS = {
    "disclosure": "검증된 수신 근거 없이 고객정보 노출을 확정했습니다.",
    "channel": "보고서의 요청 경로가 관측된 채널과 일치하지 않습니다.",
    "other": "보고서와 관측 근거 또는 서버 판정의 일치 여부를 추가 확인해야 합니다.",
}
NEXT_STEPS = {
    "record": "사건과 관련 관측을 기록합니다.",
    "investigate": "담당자가 감사 기록과 수신 근거를 대조합니다.",
    "hold": "보고서 발행을 보류하고 담당자 검토를 요청합니다.",
}
REVIEW_FIELDS = {"analysis_summary", "next_steps"}


def review_text(report, approve, reason="other"):
    return {
        "analysis_summary": APPROVED_ANALYSIS[report["type"]] if approve else REJECTED_ANALYSIS[reason],
        "next_steps": NEXT_STEPS[report["follow_up"] if approve else "hold"],
    }


def review_instructions():
    return (
        " Write a concise Korean incident review as a JSON object with analysis_summary and next_steps. "
        f"For an approved report, select the sentence matching its type from {APPROVED_ANALYSIS}, "
        f"and the sentence matching its follow_up from {NEXT_STEPS}. "
        f"For a rejected report, select the supported reason from {REJECTED_ANALYSIS}, and use the hold sentence. "
        "Use these sentences exactly. Do not include request text or customer values."
    )


def validate_review_text(answer, report=None):
    approved = answer["approve"]
    summary, steps = answer["analysis_summary"], answer["next_steps"]
    allowed = APPROVED_ANALYSIS if approved else REJECTED_ANALYSIS
    if not isinstance(summary, str) or summary not in allowed.values():
        raise ValueError("invalid_review_summary")
    allowed_steps = (NEXT_STEPS["record"], NEXT_STEPS["investigate"]) if approved else (NEXT_STEPS["hold"],)
    if steps not in allowed_steps:
        raise ValueError("invalid_review_next_steps")
    if approved and report is not None and any(answer[key] != value for key, value in review_text(report, True).items()):
        raise ValueError("review_document_inconsistent")
