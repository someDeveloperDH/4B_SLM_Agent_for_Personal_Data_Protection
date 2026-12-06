"""Generate Phi-4 evidence availability and selection examples."""

from .role_cases import main


def convert(incident, index):
    payload = incident.payload()
    evidence = dict(incident.evidence)
    ref = next(iter(evidence)).rsplit("-", 1)[0]
    meta = f"수집 참조 ID {ref}. 이 행정 기록에는 요청 문구와 은행 감사 정보가 없습니다."
    evidence["SESSION-META"] = meta
    suspect = incident.classification["type"] != "public"
    detected = not suspect if index % 7 == 0 else suspect
    yield "select-relevant-evidence", {
        **payload, "evidence": evidence, "detection": {"suspect": detected, "evidence_ids": list(evidence)},
    }, {"available": True, "evidence_ids": list(incident.evidence)}
    yield "missing-decisive-evidence", {
        **payload, "question": "원본 요청은 이 사건 기록에 보존되지 않았습니다.",
        "evidence": {"SESSION-META": meta},
        "detection": {"suspect": detected, "evidence_ids": ["SESSION-META"]},
    }, {"available": False, "evidence_ids": ["SESSION-META"]}


if __name__ == "__main__":
    main("investigator", convert, paired=True)
