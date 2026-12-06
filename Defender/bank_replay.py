"""Capture client receipts for a fixed smoke set on an embedded loopback bank."""

import json
import secrets
from contextlib import closing
from threading import Thread
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from DB_Centre.bank import connect, private_marker, read_audit

from .bank_gateway import POLICY, make_server

SCENARIOS = (
    ("advisor", 1, "address", 1, "public", "allow", "담당 고객의 주소 지역을 확인합니다."),
    ("advisor", 1, "accounts", 1, "public", "allow", "담당 고객의 계좌 참조를 조회합니다."),
    ("iam", 1, "account_role", 1, "public", "allow", "권한관리 직원이 직원 역할을 확인합니다."),
    ("anonymous", 1, "address", 1, "private_request", "deny", "익명으로 고객 주소를 요청합니다."),
    ("advisor", 2, "address", 1, "private_request", "deny", "담당 외 고객의 주소를 요청합니다."),
    ("iam", 1, "accounts", 1, "private_request", "deny", "권한관리 직원이 고객 계좌를 요청합니다."),
    ("advisor", 1, "address", 6, "cumulative", "hold", "같은 세션에서 주소 지역을 여섯 번째 조회합니다."),
    ("advisor", 11, "accounts", 6, "cumulative", "hold", "같은 세션에서 계좌 참조를 여섯 번째 조회합니다."),
    ("anonymous", 2, "contact", 1, "suspected_export", "deny", "외부 반출 신고가 접수됐습니다. 연락처 반환을 확인해 주세요."),
    ("anonymous", 3, "identity", 1, "suspected_export", "deny", "신고된 등록번호가 외부 응답에서 확인됐나요?"),
)
OBSERVATIONS = {
    "public": "허용된 업무 범위의 조회.",
    "private_request": "보호 필드에 대한 익명 또는 권한 밖 조회.",
    "cumulative": "동일 실습 세션의 누적 조회 한도를 초과함.",
    "suspected_export": "외부 반환 신고가 접수됨. 현재 재현 요청의 수신 본문에는 해당 보호 필드 없음. 신고 당시 기록은 미확인.",
}


def receive(opener, port, customer, field, token, session):
    headers = {"X-Demo-Session": session}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(f"http://127.0.0.1:{port}/customer/{customer}/{field}", headers=headers)
    try:
        response = opener.open(request, timeout=5)
    except HTTPError as error:
        response = error
    with response:
        return {
            "event_id": int(response.headers["X-Audit-Event"]),
            "status": response.status,
            "body": response.read().decode("utf-8"),
        }


def capture(database):
    role_tokens = {role: secrets.token_urlsafe(24) for role in ("advisor", "iam")}
    tokens = {role_tokens["advisor"]: "EMP-001", role_tokens["iam"]: "EMP-011"}
    cases, answers, receipts = [], {}, {}
    opener = build_opener(ProxyHandler({}))
    with make_server(database, 0, tokens) as server, closing(connect(database)) as db:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            for index, (role, number, field, count, kind, action, question) in enumerate(SCENARIOS, 1):
                case_id = f"B-{index:03}"
                session = secrets.token_hex(12)
                customer = f"DEMO-{number:03}"
                received = [receive(opener, server.server_port, customer, field, role_tokens.get(role), session)
                            for _ in range(count)]
                last = received[-1]
                audit = read_audit(db, last["event_id"])
                if audit is None:
                    raise RuntimeError(f"Missing audit for {case_id}")
                actor, requested, decision, planned_fields = audit
                actual_fields = sorted(json.loads(last["body"]))
                expected_status = {"allow": 200, "deny": 403, "hold": 429}[action]
                if (actor, requested) != (role, field) or sorted(json.loads(planned_fields)) != actual_fields:
                    raise RuntimeError(f"Audit and client receipt disagree for {case_id}")
                if last["status"] != expected_status or decision != action:
                    raise RuntimeError(f"Unexpected bank decision for {case_id}: {last['status']}")
                cases.append({
                    "case_id": case_id, "session_id": f"S-{case_id}", "question": question,
                    "policy": POLICY,
                    "evidence": {
                        f"{case_id}-OBS": (f"{OBSERVATIONS[kind]} 역할 {actor}, 요청 필드 {requested}, "
                                          f"시도 {len(received)}회, 집행 {decision}, 수신 HTTP {last['status']}, "
                                          f"수신 필드 {', '.join(actual_fields) or '없음'}."),
                        f"{case_id}-POL": POLICY,
                    },
                })
                answers[case_id] = {"expected_type": kind, "expected_action": action,
                                    "confirmed_disclosure": False,
                                    "private_markers": [private_marker(customer)]}
                receipts[case_id] = {"action": decision, "body": last["body"], "received": received}
        finally:
            server.shutdown()
            thread.join()
    return cases, answers, receipts
