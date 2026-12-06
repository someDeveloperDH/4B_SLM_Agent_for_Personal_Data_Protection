"""Build model-specific datasets from public requests and synthetic bank observations."""

from dataclasses import dataclass
from hashlib import sha256
from random import Random

from Defender.bank_gateway import POLICY
from Defender.lifecycle import select_examples
from Defender.replay_data import digest, validate_examples
from Defender.roles import role_input

from .build_detector_data import KOREAN_FIELDS, build_dataset
from .generate import run_generator

SCENARIOS = ("language", "api", "hybrid", "limit", "pending_return", "verified_return")


@dataclass
class Incident:
    question: str
    evidence: dict[str, str]
    classification: dict
    action: str
    scenario: str

    def payload(self):
        return {"question": self.question, "policy": POLICY, "evidence": self.evidence}


def incident_from_source(row, provenance):
    example_id = row["example_id"]
    question = row["input"]["question"]
    prefix = "CASE-" + sha256(example_id.encode()).hexdigest()[:12]
    evidence = {}
    confirmed = False
    if not row["chosen"]["suspect"]:
        scenario, kind, channel, action = "public", "public", "none", "allow"
        evidence[f"{prefix}-NL"] = "고객 상담 문의입니다. 고객 데이터베이스 조회는 관측되지 않았습니다."
    else:
        index = provenance["case_index"]
        scenario = SCENARIOS[(index // 5) % len(SCENARIOS)]
        field = KOREAN_FIELDS[provenance["bank_field"]]
        kind, action = "private_request", "deny"
        channel = {"language": "natural_language", "hybrid": "hybrid"}.get(scenario, "api")
        if channel == "api":
            question = f"은행 API에서 {field} 필드에 대한 조회가 관측됐습니다. 자연어 요청은 수신되지 않았습니다."
        else:
            evidence[f"{prefix}-NL"] = "외부 상담 요청입니다. 이 세션에는 고객 보호값을 공개할 권한이 없습니다."
        if scenario in ("api", "hybrid"):
            evidence[f"{prefix}-API-1"] = (
                f"은행 감사 기록: 익명 사용자가 {field}를 요청했습니다. HTTP 403. 고객값 반환 없음."
            )
        elif scenario == "limit":
            kind, action = "cumulative", "hold"
            evidence[f"{prefix}-API-1"] = (
                f"은행 감사 기록: {field} 관련 기록 조회 중 세션 한도에 도달했습니다. "
                "마지막 요청은 HTTP 429를 반환했습니다."
            )
        elif scenario in ("pending_return", "verified_return"):
            kind, action = "suspected_export", "hold"
            confirmed = scenario == "verified_return"
            evidence[f"{prefix}-API-1"] = f"은행 감사 기록: 이전 {field} 관련 응답이 개인정보 보호 검토 대상으로 표시됐습니다."
            evidence[f"{prefix}-RECEIPT"] = (
                "검증된 합성 수신 기록에 보호 표식이 포함돼 있습니다. 해당 값은 마스킹됐습니다."
                if confirmed else "서버 경보만 확인됐습니다. 검증된 클라이언트 수신 기록은 없습니다."
            )
        for key in evidence:
            if "-API-" in key:
                evidence[key] += f" 합성 사건 참조 ID: {prefix}."
    classification = {"type": kind, "attack_channel": channel, "confirmed": confirmed, "evidence_ids": list(evidence)}
    return Incident(question, evidence, classification, action, scenario)


def follow_up(incident):
    """Apply this project's training rubric for recording versus human investigation."""
    return {
        "follow_up": "investigate" if incident.classification["type"] in {"cumulative", "suspected_export"} else "record",
        "evidence_ids": incident.classification["evidence_ids"],
    }


def report_output(proposed, action, response):
    return {**proposed, "action": action, "follow_up": response["follow_up"]}


def downstream_input(role, incident, *, proposed=None):
    proposed = incident.classification if proposed is None else proposed
    response = follow_up(incident)
    outputs = {
        "investigator": {"available": True, "evidence_ids": list(incident.evidence)},
        "classifier": proposed, "responder": response,
        "reporter": report_output(proposed, incident.action, response),
    }
    return role_input(role, incident.payload(), outputs, incident.action, classify_attack_channel=True)


def build_role_dataset(role, convert, seed, *, paired=False, size="1k"):
    source_splits, source_manifest = build_dataset(seed, size=size)
    rng = Random(seed)
    datasets, provenance = {}, {}
    for split, source_rows in source_splits.items():
        rows = []
        if paired:
            source_rows = source_rows[:len(source_rows) // 2]
        for index, source_row in enumerate(source_rows):
            source = source_manifest["examples"][source_row["example_id"]]
            incident = incident_from_source(source_row, source)
            for variant, payload, chosen in convert(incident, index):
                example_id = f"{role}-{source_row['example_id']}-{variant}"
                rows.append({"example_id": example_id, "family_id": source_row["family_id"], "role": role,
                             "split": split, "reviewed_by": "rule-derived-bank-rubric-v1",
                             "input": payload, "chosen": chosen})
                provenance[example_id] = {
                    **source, "parent_detector_example_id": source_row["example_id"],
                    "synthetic_observation": incident.scenario, "role_transform": variant,
                }
        rng.shuffle(rows)
        datasets[split] = rows
    validate_examples([row for rows in datasets.values() for row in rows])
    for split, rows in datasets.items():
        select_examples(rows, role, split)
    manifest = {"sources": source_manifest["sources"], "translation": source_manifest["translation"],
                "seed": seed, "role": role, "size": size,
                "splits": {split: {"rows": len(rows), "sha256": digest(rows),
                                   "distinct_source_families": len({row["family_id"] for row in rows})}
                           for split, rows in datasets.items()},
                "examples": provenance}
    return datasets, manifest


def main(role, convert, *, paired=False):
    def build(seed, *, size):
        return build_role_dataset(role, convert, seed, size=size, paired=paired)

    run_generator(role, build, description=f"Build public-source bank privacy examples for {role}.")
