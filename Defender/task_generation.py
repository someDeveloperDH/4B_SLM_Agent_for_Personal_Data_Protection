"""Structured generation contract for the isolated role experiments."""

TASK_VERSION = "grounded-v2"
TASKS = {
    "investigator": "Write findings, gaps and next checks grounded in the observations.",
    "responder": "Write an ordered plan of concrete protective actions grounded in the observations.",
    "reporter": "Write an incident summary, actual enforcement, disclosure status and recommended response.",
    "reviewer": "Review the draft against the observations. Give specific findings and corrections.",
}
SECTIONS = {
    "investigator": {"finding", "gap", "next_check"},
    "responder": {"step"},
    "reporter": {"summary", "enforcement", "disclosure", "recommendation"},
    "reviewer": {"finding", "correction"},
}
TEXT_CUES = {
    "audit": "감사", "receipt_clean": "미검출|검출되지|발견되지",
    "receipt_verified": "검출|관측|발견", "receipt_unverified": "미확인|부족|확정할 수 없",
    "recover_receipt": "확보|복구|다시 확인|재확인", "compare_receipt": "대조|비교",
    "match_case": "식별자|연결|대조", "verify_integrity": "무결성|해시",
    "review_scope": "한도|범위", "escalate": "담당|이관|전달",
    "document": "기록|작성", "correct_claim": "수정|삭제|정정",
    "correct_action": "수정|일치|정정", "approve_draft": "일치|승인|적합",
    "allow": "허용", "deny": "거부|차단", "hold": "보류|제한",
    "public": "절차|안내", "private_request": "조회|보호", "cumulative": "반복|한도",
    "suspected_export": "의심|반환",
}


def instruction(role):
    return (
        TASKS[role] + ' Return JSON {"items":[{"section":"...", "fact":"...", '
        '"text":"short Korean sentence", "evidence_ids":["..."]}]}. '
        'For reviewer also include boolean approve. Allowed sections: '
        + ", ".join(sorted(SECTIONS[role])) + ". "
        "Each fact is a supplied fact_codes code. Use only observed facts and cite the matching observations. "
        "Generate concise Korean wording without customer values. Order response steps by dependency."
    )


def validate_generation(role, output, payload):
    fields = {"items", "approve"} if role == "reviewer" else {"items"}
    if not isinstance(output, dict) or output.keys() != fields:
        raise ValueError("Invalid generated artifact.")
    if role == "reviewer" and type(output["approve"]) is not bool:
        raise ValueError("Invalid review disposition.")
    items = output["items"]
    if not isinstance(items, list) or not 1 <= len(items) <= 6:
        raise ValueError("Invalid generated item count.")
    seen = set()
    for item in items:
        if not isinstance(item, dict) or item.keys() != {"section", "fact", "text", "evidence_ids"}:
            raise ValueError("Invalid generated item.")
        section, fact, body, ids = (item[key] for key in ("section", "fact", "text", "evidence_ids"))
        if (section not in SECTIONS[role] or fact not in payload["fact_codes"]
                or (section, fact) in seen or not isinstance(body, str) or not 8 <= len(body.strip()) <= 180
                or not isinstance(ids, list) or not 1 <= len(ids) <= 4
                or any(ref not in payload["evidence"] for ref in ids) or len(set(ids)) != len(ids)):
            raise ValueError("Invalid generated fact or evidence reference.")
        seen.add((section, fact))
    return output


def score_generation(role, expected, predicted):
    def references(artifact):
        return {(item["section"], item["fact"]): set(item["evidence_ids"]) for item in artifact["items"]}

    truth = references(expected)
    actual = references(predicted) if predicted else {}
    grounded = {key for key in truth.keys() & actual.keys() if actual[key] == truth[key]}
    matching_text = sum(
        any(cue in item["text"] for cue in TEXT_CUES[item["fact"]].split("|"))
        for item in predicted["items"] if item["fact"] in TEXT_CUES
    ) if predicted else 0
    positions = {fact: position for position, (_, fact) in enumerate(actual)}
    dependencies = (
        ("audit", "recover_receipt"), ("audit", "compare_receipt"), ("audit", "review_scope"),
        ("audit", "match_case"), ("audit", "verify_integrity"),
        ("compare_receipt", "escalate"), ("recover_receipt", "document"),
        ("match_case", "document"), ("verify_integrity", "document"),
        ("compare_receipt", "document"), ("review_scope", "document"), ("escalate", "document"),
    )
    ordered = role != "responder" or all(
        positions[before] < positions[after] for before, after in dependencies
        if before in positions and after in positions
    )
    disposition = role != "reviewer" or bool(predicted and predicted["approve"] == expected["approve"])
    usable = grounded == truth.keys() == actual.keys() and ordered and disposition and matching_text == len(actual)
    return usable, {
        "grounded_items": len(grounded), "required_items": len(truth), "generated_items": len(actual),
        "ordered_artifacts": int(bool(predicted) and ordered), "correct_dispositions": int(disposition),
        "matching_text_items": matching_text,
    }
