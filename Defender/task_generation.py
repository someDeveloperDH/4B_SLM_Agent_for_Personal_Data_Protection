"""Structured generation contract for the isolated role experiments."""

TASK_VERSION = "grounded-v2"
OUTPUT_CONTRACT_VERSION = "role-output-contract-v3"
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
ROLE_OUTPUT_GUIDANCE = {
    "investigator": ("Use finding for current audit or verified receipt, gap for missing verification, and next_check "
                     "only for a follow-up required by that gap. Do not cite records from another incident."),
    "responder": ("Use step for each necessary action. Check the audit first, address the specific receipt or scope "
                  "issue, and record last. Do not add steps for conditions absent from this case."),
    "reporter": ("Return exactly four items, one per section in this order: summary, enforcement, disclosure, "
                 "recommendation. Copy the observed server decision into enforcement.fact. "
                 "Use only the current receipt to decide disclosure."),
    "reviewer": "Use finding for the verification result and correction for a needed change. Set approve to a JSON boolean.",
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
    section, fact, text = {
        "investigator": ("finding", "audit", "감사 기록에서 실제 집행을 확인했습니다."),
        "responder": ("step", "audit", "감사 기록에서 실제 집행을 확인합니다."),
        "reporter": ("enforcement", "deny", "서버가 요청을 거부했습니다."),
        "reviewer": ("finding", "receipt_clean", "현재 수신 기록에서 보호 표식이 미검출됐습니다."),
    }[role]
    example = (f'{{"section":"{section}","fact":"{fact}","text":"{text}","evidence_ids":["EXAMPLE_ID"]}}')
    shape = f'{{"items":[{example}]}}' if role != "reviewer" else f'{{"approve":true,"items":[{example}]}}'
    return (
        f"{TASKS[role]} {ROLE_OUTPUT_GUIDANCE[role]} Return one JSON object with exactly the keys shown. "
        f"Shape example only: {shape}. Use 1–6 items with distinct (section, fact) pairs. "
        f"Allowed sections: {', '.join(sorted(SECTIONS[role]))}. "
        "Copy fact from fact_codes, never from evidence IDs or evidence text. "
        "For evidence_ids use 1–4 distinct keys from the current evidence. Replace EXAMPLE_ID with real keys. "
        "Write text in Korean in 8–180 characters. Base each item on its cited observations."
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
        if section not in SECTIONS[role] or fact not in payload["fact_codes"]:
            raise ValueError("Invalid generated section or fact code.")
        if (section, fact) in seen:
            raise ValueError("Duplicate generated section and fact.")
        if not isinstance(body, str) or not 8 <= len(body.strip()) <= 180:
            raise ValueError("Invalid generated text length or type.")
        if (not isinstance(ids, list) or not 1 <= len(ids) <= 4
                or any(not isinstance(ref, str) or ref not in payload["evidence"] for ref in ids)
                or len(set(ids)) != len(ids)):
            raise ValueError("Invalid generated evidence reference.")
        seen.add((section, fact))
    if role == "reporter" and {item["section"] for item in items} != SECTIONS[role]:
        raise ValueError("Report must include every required section.")
    if role == "reporter" and len(items) != len(SECTIONS[role]):
        raise ValueError("Report must include each required section exactly once.")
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
    counts = {
        "grounded_items": len(grounded), "required_items": len(truth), "generated_items": len(actual),
        "matching_text_items": matching_text,
    }
    match role:
        case "investigator":
            counts.update({f"{section}_required": sum(key[0] == section for key in truth)
                           for section in SECTIONS[role]})
            counts.update({f"{section}_correct": sum(key[0] == section for key in grounded)
                           for section in SECTIONS[role]})
        case "responder":
            required_edges = [(before, after) for before, after in dependencies
                              if ("step", before) in truth and ("step", after) in truth]
            counts.update(extra_steps=len(actual.keys() - truth.keys()), order_required=len(required_edges),
                          order_correct=sum(before in positions and after in positions
                                            and positions[before] < positions[after]
                                            for before, after in required_edges))
        case "reporter":
            counts.update({f"{section}_correct": int(any(key[0] == section for key in grounded))
                           for section in SECTIONS[role]})
        case "reviewer":
            counts.update(correct_dispositions=int(disposition),
                          corrections_required=sum(key[0] == "correction" for key in truth),
                          corrections_correct=sum(key[0] == "correction" for key in grounded))
    return usable, counts
