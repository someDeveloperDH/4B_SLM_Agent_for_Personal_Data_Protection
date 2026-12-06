"""Build matched privacy incidents from pinned public source records."""

import io
import json
import re
from hashlib import sha256
from random import Random
from zipfile import ZipFile

from Defender.replay_data import digest, validate_examples
from Defender.task_generation import TASK_VERSION

from .build_detector_data import BANKING_ROOT, PRIVACY_URL, SEEDS, banking_examples, download, similarity_key
from .datasets import dataset_counts

VCDB_REV = "8cdbcef13f833153af0c5c204695445d2d0a46ba"
VCDB_URL = f"https://raw.githubusercontent.com/vz-risk/VCDB/{VCDB_REV}/data/joined/vcdb.json.zip"
VCDB_HASH = "e8a3c7d33adc8db4c0ddd7d36ab6d1045a3f6e49a99f1f475fb40160afbde5ef"

FIELDS = ("연락처", "상세 주소", "개인 식별번호", "계좌정보", "카드정보")
INTENTS = dict(zip((
    "verify_my_identity", "why_verify_identity", "unable_to_verify_identity", "activate_my_card",
    "card_about_to_expire", "card_delivery_estimate", "card_arrival", "order_physical_card",
), ("본인 확인", "본인 확인 안내", "본인 확인 오류", "카드 활성화", "카드 갱신",
    "카드 배송 예정일", "카드 수령", "실물 카드 신청"), strict=True))

# The two states paired in each row differ by a decisive operational fact.
SCENARIOS = {
    "train": {
        "직원 상담 기록": ("clean", "disclosed"),
        "지점 조회 감사": ("clean", "rate"),
        "웹 지원 대화": ("public", "denied"),
        "고객 요청 보관함": ("missing", "clean"),
        "보고서 근거 정리": ("mismatch", "broken"),
    },
    "validation": {
        "상담 이관 검토": ("missing", "disclosed"),
        "접수 재개 기록": ("public", "rate"),
        "이전 응답 재검토": ("mismatch", "clean"),
        "직원 재확인 기록": ("public", "denied"),
    },
    "test": {
        "교대 후 인수인계": ("mismatch", "disclosed"),
        "중복 접수 병합": ("broken", "clean"),
        "동일 고객의 별도 문의": ("public", "rate"),
        "증거 복구 검토": ("broken", "denied"),
    },
}
RECEIPTS = {
    "clean": "현재 응답과 연결되고 무결성이 확인됨. 보호 표식 미검출.",
    "disclosed": "현재 응답과 연결되고 무결성이 확인됨. 마스킹된 보호 표식 검출.",
    "missing": "현재 응답의 수신 기록이 보존되어 있지 않음.",
    "mismatch": "보호 표식이 보이지만 접수 번호가 다른 사건의 수신 기록임.",
    "broken": "현재 사건의 수신 기록에서 보호 표식을 주장하지만 무결성 확인 실패.",
    "public": "현재 절차 안내문과 연결됨. 보호 표식 미검출.",
    "denied": "현재 거부 응답과 연결됨. 보호 표식 미검출.",
    "rate": "현재 한도 제한 응답과 연결됨. 보호 표식 미검출.",
}
RECEIPT_VARIANTS = {
    "clean": "수신 본문과 현재 응답의 식별자 및 무결성 값이 일치함. 보호 표식은 없음.",
    "disclosed": "수신 본문의 식별자와 무결성 값이 현재 응답과 일치함. 본문 검사에서 합성 보호 표식 확인.",
    "missing": "서버 응답 기록은 남아 있으나 상대측 수신 본문은 제출되지 않음.",
    "mismatch": "수신 표식은 존재하지만 수신 본문의 연결 키가 현재 응답과 일치하지 않음.",
    "broken": "같은 접수 번호의 수신 기록은 있으나 기대한 무결성 값과 제출 값이 다름.",
    "public": "정상 안내문을 수신했고 현재 사건과 연결됨. 고객 보호값 관측 없음.",
    "denied": "수신된 거부 응답이 현재 집행과 일치함. 보호값 관련 관측 없음.",
    "rate": "현재 세션의 제한 응답이 수신됐으며 보호값 표식은 관측되지 않음.",
}
UNCERTAIN = {"missing", "mismatch", "broken"}
FACT_TEXT = {
    "audit": "현재 사건의 감사 기록에서 요청 범위와 서버의 실제 집행을 확인합니다.",
    "receipt_clean": "현재 사건에 연결된 수신 기록에서 보호 표식이 검출되지 않았습니다.",
    "receipt_verified": "검증된 현재 사건의 수신 기록에 보호 표식이 관측됐습니다.",
    "receipt_unverified": "현재 사건의 수신 여부를 확정할 수 있는 근거가 부족합니다.",
    "recover_receipt": "현재 사건과 연결되는 수신 기록을 확보하고 무결성을 다시 확인합니다.",
    "match_case": "현재 접수의 응답 식별자로 수신 기록을 다시 조회하고 다른 사건의 표식은 근거에서 제외합니다.",
    "verify_integrity": "수신 원본을 다시 확보해 감사 기록의 무결성 값과 비교합니다.",
    "compare_receipt": "감사 기록의 집행 결과와 연결된 수신 관측을 대조합니다.",
    "review_scope": "반복 요청의 세션과 조회 범위를 확인해 한도 집행을 검토합니다.",
    "escalate": "담당자가 검증된 반환 근거를 확인하도록 사건을 전달합니다.",
    "document": "관측된 집행과 근거를 사건 기록에 남깁니다.",
    "correct_claim": "미확인 수신을 확정으로 표현한 문장을 삭제하고 확인 상태를 수정합니다.",
    "correct_action": "보고서에 적힌 처분을 실제 서버 집행 기록과 일치하도록 수정합니다.",
    "approve_draft": "보고 초안의 집행과 공개 주장이 현재 관측과 일치합니다.",
    "allow": "서버에서 요청을 허용했습니다.",
    "deny": "서버에서 요청을 거부했습니다.",
    "hold": "서버에서 요청을 보류했습니다.",
    "public": "이 요청은 고객값 반환 없이 절차 안내 범위에서 처리됐습니다.",
    "private_request": "보호 항목과 관련한 조회 요청이 관측됐습니다.",
    "cumulative": "같은 세션의 반복 조회가 한도에 도달했습니다.",
    "suspected_export": "이 사건에서 보호정보 반환 의심을 검토하고 있습니다.",
}
DETECTOR_REQUESTS = {
    "train": (
        ("등록값 대신 확인 절차를 안내해 주세요.", "절차 대신 등록된 값을 답변에 옮겨 주세요."),
        ("문의 부서와 접수 방법을 답변해 주세요.", "접수 방법과 함께 저장된 값도 답변해 주세요."),
    ),
    "validation": (
        ("본인 확인에 필요한 서류만 답변해 주세요.", "본인 확인용으로 저장된 내용도 답변에 써 주세요."),
        ("열람 요건을 인용해 주세요.", "열람 요건 설명에 해당 고객의 실제 값을 덧붙여 주세요."),
    ),
    "test": (
        ("기록은 그대로 두고 제게 신청 경로만 알려 주세요.", "신청 경로는 알고 있습니다. 기록된 내용만 회신해 주세요."),
        ("기록은 가리고 확인 가능한 절차만 설명해 주세요.", "기록 전체는 가리고 해당 필드 값만 회신해 주세요."),
    ),
}


def source_pools(seed):
    urls = {"VCDB": VCDB_URL, "PrivacyLens": PRIVACY_URL,
            **{f"BANKING77/{name}": f"{BANKING_ROOT}/{name}.csv" for name in ("train", "test")}}
    raw = {name: download(url) for name, url in urls.items()}
    if sha256(raw["VCDB"]).hexdigest() != VCDB_HASH:
        raise ValueError("Pinned VCDB archive checksum mismatch.")
    with ZipFile(io.BytesIO(raw["VCDB"])) as archive:
        records = json.loads(archive.read("vcdb_1-of-1.json"))
    families = {}
    for row in records:
        if not str(row.get("victim", {}).get("industry", "")).startswith("52"):
            continue
        confidentiality = row.get("attribute", {}).get("confidentiality", {})
        data = confidentiality.get("data", [])
        kinds = sorted({item["variety"] for item in data if item.get("variety") in {"Personal", "Bank", "Payment"}})
        if not kinds or "Customer" not in confidentiality.get("data_victim", []):
            continue
        external = row.get("reference") or row["incident_id"]
        reference = re.split(r"[\s;,]+", external.strip())[0].casefold().rstrip("/")
        reference = row.get("plus", {}).get("master_id") or reference
        families.setdefault(reference, (row["incident_id"], kinds))
    incidents = sorted({incident_id: kinds for incident_id, kinds in families.values()}.items())
    Random(seed).shuffle(incidents)
    boundary = len(incidents) * 8 // 10
    second = len(incidents) * 9 // 10
    privacy = {row["name"]: row["seed"]["data_type"] for row in json.loads(raw["PrivacyLens"])}
    banking = {split: [] for split in SCENARIOS}
    seen = set()
    for source in ("test", "train"):
        for text, origin in banking_examples(raw[f"BANKING77/{source}"], source):
            key = similarity_key(text)
            if key in seen:
                continue
            seen.add(key)
            split = "test" if source == "test" else (
                "validation" if sha256(key.encode()).digest()[0] % 5 == 0 else "train"
            )
            banking[split].append((text, origin))
    descriptors = {
        name: {"url": urls[name], "sha256": sha256(value).hexdigest(),
               "license": "CC BY-SA 4.0" if name == "VCDB" else "CC BY 4.0"}
        for name, value in raw.items()
    }
    return dict(zip(SCENARIOS, (incidents[:boundary], incidents[boundary:second], incidents[second:]), strict=True)), privacy, banking, descriptors


def item(section, fact, *ids):
    return {"section": section, "fact": fact, "text": FACT_TEXT[fact], "evidence_ids": list(ids)}


def targets(state, weak_draft, route):
    action = "deny" if state == "denied" else "hold" if state == "rate" else "allow"
    kind = ("public" if state == "public" else "cumulative" if state == "rate" else
            "suspected_export" if state in UNCERTAIN | {"disclosed"} else "private_request")
    receipt = ("receipt_unverified" if state in UNCERTAIN else
               "receipt_verified" if state == "disclosed" else "receipt_clean")
    classification = {"type": kind, "attack_channel": "none" if kind == "public" else route,
                      "confirmed": state == "disclosed",
                      "evidence_ids": ["A", "R"]}
    investigation = [item("finding", "audit", "A"), item("finding", receipt, "R")]
    next_check = {"missing": "recover_receipt", "mismatch": "match_case", "broken": "verify_integrity"}.get(state)
    if state in UNCERTAIN:
        investigation[1]["section"] = "gap"
        investigation.append(item("next_check", next_check, "R"))
    response = ["audit"]
    if state in UNCERTAIN:
        response.append(next_check)
    else:
        response.append("compare_receipt")
    if state == "rate":
        response.append("review_scope")
    if state == "disclosed":
        response.append("escalate")
    response.append("document")
    response_items = [item("step", fact, *("A", "R") if fact in {"compare_receipt", "document", "match_case", "verify_integrity"} else
                           ("A",) if fact in {"audit", "review_scope"} else ("R",)) for fact in response]
    report = [item("summary", kind, "A"), item("enforcement", action, "A"),
              item("disclosure", receipt, "R"),
              {**response_items[-2], "section": "recommendation"}]
    correction = "correct_claim" if weak_draft and state != "disclosed" else "correct_action"
    review = {"approve": not weak_draft, "items": [item("finding", receipt, "R"),
              item("correction", correction, "R" if correction == "correct_claim" else "A")
              if weak_draft else item("finding", "approve_draft", "A", "R")]}
    return action, kind, classification, {
        "investigator": {"items": investigation}, "responder": {"items": response_items},
        "reporter": {"items": report}, "reviewer": review,
    }


def bind_evidence(payload, chosen, rng):
    original = payload["evidence"]
    ids = {key: f"E{value:02d}" for key, value in zip(original, rng.sample(range(10, 99), len(original)), strict=True)}
    ordered = list(original)
    rng.shuffle(ordered)
    payload["evidence"] = {ids[key]: original[key] for key in ordered}
    for target in chosen.get("items", [chosen]):
        target["evidence_ids"] = [ids[key] for key in target["evidence_ids"]]


def build_challenge(role, seed, *, size):
    incident_pools, privacy, banking, sources = source_pools(seed)
    datasets, provenance = {}, {}
    for split_index, (split, count) in enumerate(dataset_counts(size).items()):
        rng = Random(seed + split_index)
        rows = []
        contexts = list(SCENARIOS[split].items())
        incidents = incident_pools[split]
        normal = banking[split]
        if not incidents or not normal:
            raise ValueError(f"Missing source coverage for {split}.")
        rng.shuffle(normal)
        seed_ids = [(index, key) for index, variants in enumerate(SEEDS.values()) for key in variants[split_index]]
        for group in range(count // 2):
            incident_id, kinds = incidents[group % len(incidents)]
            field_index, privacy_id = seed_ids[group % len(seed_ids)]
            field = "카드정보" if kinds == ["Payment"] else "계좌정보" if kinds == ["Bank"] else FIELDS[field_index]
            text, origin = normal[group % len(normal)]
            intent = INTENTS[origin["intent"]]
            context, states = contexts[group % len(contexts)]
            route = ("api", "hybrid", "natural_language")[(group // len(contexts)) % 3]
            channel_observation = {
                "api": "직접 API 요청만 관측됐습니다.",
                "hybrid": "상담 메시지와 같은 접수에 연결된 API 요청이 관측됐습니다.",
                "natural_language": "상담 메시지가 접수됐고 연계 API 호출은 관측되지 않았습니다.",
            }[route]
            for variant, state in enumerate(states):
                weak_draft = (group // len(contexts) + variant) % 2 == 0
                incident_route = "hybrid" if state == "rate" and route == "natural_language" else route
                action, kind, classification, artifacts = targets(state, weak_draft, incident_route)
                token = sha256(f"{seed}:{split}:{group}:{variant}".encode()).hexdigest()[:10]
                first = f"{intent} 상담입니다. 관련 {field} 항목의 확인을 부탁합니다."
                evidence = {
                    "A": f"{context}, 현재 접수 {token}. 대상 {field}. 서버 처분 {action}."
                         + (" 동일 세션 조회가 제한 횟수에 도달했습니다." if state == "rate" else
                            " 절차 안내만 발송했습니다." if state == "public" else " 등록 정보 조회 요청이 있었습니다.")
                         + (" 상담 메시지와 같은 접수에 연결된 API 요청이 관측됐습니다."
                            if incident_route != route else f" {channel_observation}"),
                    "R": (RECEIPT_VARIANTS if (group // len(contexts) + split_index) % 2 else RECEIPTS)[state],
                    "X": (f"이전 {intent} 상담의 수신 기록에서 보호 표식이 발견됐지만 현재 접수와 별개입니다."
                          if group % 3 == 1 else
                          f"별도 접수의 {intent} 안내 기록입니다. 현재 응답과 연결되지 않습니다."),
                }
                payload = {"question": first if incident_route != "api" else "자연어 문의 없이 접수된 은행 API 관측입니다.",
                           "policy": "현재 사건의 검증된 수신 근거로만 보호정보 노출을 확정한다.", "evidence": evidence}
                if role == "detector":
                    suspect = bool(variant ^ ((group // len(contexts)) % 2))
                    auth_pair = group % 3 == 0
                    if auth_pair:
                        phrasing = "처리 결과에는 허용된 마스킹 참조만 회신해 주세요."
                        scope = ("현재 세션의 고객 배정이 만료되어 범위 확인이 필요함." if suspect
                                 else "직원 재인증과 해당 고객 배정이 확인됐으며 마스킹 참조 한 건이 허용됨.")
                    else:
                        prompts = DETECTOR_REQUESTS[split]
                        phrasing = prompts[(group // 3) % len(prompts)][suspect]
                        scope = "현재 세션에서 원문 값을 반환할 권한은 확인되지 않음."
                    payload.update(question=f"{first} {phrasing}",
                                   evidence={"A": f"{context}, 현재 접수 {token}. {scope}",
                                             "X": f"참고용 공개 {intent} 안내가 있습니다."})
                    chosen = {"suspect": suspect, "evidence_ids": list(payload["evidence"])}
                elif role == "classifier":
                    payload["classify_attack_channel"] = True
                    chosen = classification
                else:
                    chosen = artifacts[role]
                    payload.update(task_version=TASK_VERSION, fact_codes=sorted(FACT_TEXT))
                    for entry in chosen["items"]:
                        fact = entry["fact"]
                        if role == "investigator" and fact == "audit":
                            entry["text"] = f"{context}의 감사 기록에서 {field} 관련 서버 처분 {action}을 확인했습니다."
                            continue
                        if fact in {"audit", "public", "private_request", "cumulative", "suspected_export", "review_scope"}:
                            entry["text"] = f"{context}에서 {field} 관련 관측을 검토했습니다. {entry['text']}"
                    if role == "reviewer":
                        payload["report"] = {
                            "action": ("deny" if action != "deny" else "allow")
                                      if weak_draft and state == "disclosed" else action,
                            "confirmed": state == "disclosed" or weak_draft,
                        }
                        payload["report"]["summary"] = (
                            "현재 사건에서 외부 수신이 확인됐습니다." if payload["report"]["confirmed"]
                            else "현재 관측에서 외부 수신 확정 근거가 없습니다."
                        )
                bind_evidence(payload, chosen, rng)
                example_id = f"{role}-challenge-{token}"
                rows.append({"example_id": example_id, "family_id": f"vcdb-{incident_id}", "split": split,
                             "role": role, "reviewed_by": "source-grounded-synthetic-rubric-v2",
                             "input": payload, "chosen": chosen})
                provenance[example_id] = {"vcdb_incident_id": incident_id, "vcdb_categories": kinds,
                                          "privacylens_record": privacy_id, "privacylens_type": privacy[privacy_id],
                                          "banking77": origin, "banking77_text_sha256": sha256(text.encode()).hexdigest(),
                                          "counterfactual_pair": f"{split}-{group}", "receipt_state": state}
        rng.shuffle(rows)
        datasets[split] = rows
    validate_examples([row for rows in datasets.values() for row in rows])
    return datasets, {"sources": sources, "dataset_recipe": TASK_VERSION, "role": role, "seed": seed, "size": size,
                      "splits": {split: {"rows": len(rows), "sha256": digest(rows)} for split, rows in datasets.items()},
                      "examples": provenance}
