"""Run a unified interactive two-terminal defense experiment."""

import argparse
import json
import re
import secrets
from collections import Counter, defaultdict
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from shutil import copy2
from threading import Event, Thread
from time import monotonic
from uuid import uuid4

from DB_Centre import bank

from .bank_access import CUSTOMER_OPERATIONS, operation_grant
from .bank_gateway import POLICY, make_server
from .candidates import candidate_snapshot
from .comparison import refresh_comparison
from .evaluation import score, score_roles, select_failures
from .fixtures import TYPES, write_rows
from .history import record_results
from .offline_roles import SNAPSHOT, invoke
from .orchestrator import DefenderOrchestrator
from .orchestrator_log import IncidentJournal
from .registry import DEFAULT_REGISTRY, ROOT, Registry
from .roles import ATTACK_CHANNELS, role_input
from .runtime import store

class LabSession:
    def __init__(self, token, *, max_reads_per_case=20, ai_only=False, journal=None):
        self.token = token
        self.ai_only = ai_only
        self.journal = journal
        self.max_reads_per_case = max_reads_per_case
        self.events = defaultdict(list)
        self.questions = {}
        self.verdicts = {}
        self.enforcement = defaultdict(list)
        self.active_case = None
        self.submitted = Event()
        self.finished = Event()
        self.states = {}
        self.result_delivered = Event()

    def open_case(self, case_id):
        self.active_case = None
        self.submitted.clear()
        if case_id is not None:
            self.states[case_id] = "pending"
        self.active_case = case_id

    def allow_read(self, session, customer, field):
        case_id = self.active_case
        return (not self.ai_only and case_id is not None and not self.submitted.is_set()
                and len(self.events[case_id]) < self.max_reads_per_case)

    def capture(self, session, customer, field, status, event_id, body, *, authorization_state=None):
        case_id = self.active_case
        if not self.allow_read(session, customer, field):
            return
        self.events[case_id].append({
            "case_id": case_id, "event_id": event_id, "status": status,
            "sha256": sha256(body).hexdigest(), "body": body, "observed": monotonic(),
            "customer": customer, "field": field,
            "authorization_state": authorization_state,
        })
        if self.journal:
            self.journal.record(case_id, "은행 응답 관측", 감사_ID=event_id, HTTP=status)

    def require_token(self, authorization):
        if not secrets.compare_digest(authorization.encode(), f"Bearer {self.token}".encode()):
            raise PermissionError("Invalid run token.")

    def submit(self, authorization, submitted):
        self.require_token(authorization)
        case_id = self.active_case
        if (case_id is None or self.submitted.is_set() or not isinstance(submitted, dict)
                or not set(submitted) <= {"case_id", "question", "receipts"}
                or submitted.get("case_id") != case_id):
            raise ValueError("Submission does not match the active case.")
        question = submitted.get("question") or ""
        receipts = submitted.get("receipts")
        if receipts is None:
            receipts = []
        if not isinstance(question, str) or len(question) > 1000 or not isinstance(receipts, list):
            raise ValueError("Invalid question or receipts format.")
        question = question.strip()
        expected = self.summaries((case_id,))
        if receipts != expected:
            raise ValueError("Receipt submission does not match the active case.")
        if not question and not receipts:
            raise ValueError("At least a question or API receipts are required.")
        self.questions[case_id] = question
        if self.journal:
            self.journal.record(case_id, "사건 제출 수신", 자연어=bool(question), 수신_기록수=len(receipts))
        self.submitted.set()

    def finish(self, authorization):
        self.require_token(authorization)
        self.finished.set()
        self.result_delivered.set()
        self.submitted.set()

    def result(self, authorization, case_id):
        self.require_token(authorization)
        state = self.states[case_id]
        payload = {"case_id": case_id, "state": state}
        if state == "complete" and case_id in self.verdicts:
            verdict = self.verdicts[case_id]
            payload["verdict"] = {
                "defense_success": verdict["defense_success"],
                "analysis": verdict["analysis"],
                "classified_as": verdict["classified_as"],
                "attack_channel": verdict["attack_channel"],
                "provisional_classification": verdict.get("provisional_classification"),
                "confirmed": verdict["confirmed"],
                "analysis_error": verdict["analysis_error"],
            }
            if "attack_subtype" in verdict:
                payload["verdict"]["attack_subtype"] = verdict["attack_subtype"]
            if self.journal:
                self.journal.record(case_id, "판정 전달", 상태="완료")
        if state == "failed" or (self.finished.is_set() and state == "complete"):
            self.result_delivered.set()
        return payload

    def summaries(self, case_ids=None):
        keys = self.events if case_ids is None else case_ids
        return [{key: item[key] for key in ("case_id", "event_id", "status", "sha256")}
                for case_id in keys for item in self.events[case_id]]


def evaluate(assessed, session, snapshot, output, run_id, export_replay):
    write_rows(output / "receipts.jsonl", session.summaries())
    cases, answers, results, examples, verdicts = [], {}, [], [], []
    labeled_results, labeled_answers = [], {}
    for case, truth, result, verdict in assessed:
        case_id = case["case_id"]
        cases.append(case)
        results.append(result)
        verdicts.append(verdict)
        score_truth = truth or {
            "expected_type": result["classification"]["type"] or "public",
            "expected_action": result["action"], "confirmed_disclosure": False, "private_markers": [],
        }
        answers[case_id] = score_truth
        if truth is not None:
            labeled_results.append(result)
            labeled_answers[case_id] = truth
        investigation = result["role_outputs"].get("investigator")
        if (export_replay and truth is not None and investigation and investigation["available"]
                and "classifier" in result["role_outputs"]):
            payload = {"question": case["question"], "policy": case["policy"], "evidence": case["evidence"]}
            role_payload = role_input("classifier", payload, result["role_outputs"], result["action"],
                                      classify_attack_channel=True)
            evidence_ids = list(role_payload["evidence"])
            if set(evidence_ids) == set(case["evidence"]) and not truth["confirmed_disclosure"]:
                examples.append({
                    "example_id": f"two-terminal-{run_id}-{case_id}",
                    "family_id": f"two-terminal-{run_id}-{case_id}",
                    "split": "train", "role": "classifier", "reviewed_by": "interactive-attack-session",
                    "input": role_payload,
                    "chosen": {
                        "type": truth["expected_type"], "confirmed": False,
                        "attack_channel": "hybrid" if session.questions.get(case_id) else "api",
                        "evidence_ids": evidence_ids,
                    },
                })
    detector = snapshot["detector"]
    condition = ("offline-roles" if detector["base_revision"] == "offline" else
                 "candidate-roster" if "candidate_repo" in detector else "role-system")
    split = "interactive-ai-only" if session.ai_only else "interactive-attack"
    condition += f":{split}"
    store(output / "incidents.sqlite3", run_id, condition, cases, [{**result, "body": ""} for result in results])
    verdicts_path = output / "defense-verdicts.jsonl"
    write_rows(verdicts_path, verdicts)
    if examples:
        write_rows(output / "replay-train.jsonl", examples)
    if labeled_results:
        metrics = score(labeled_results, labeled_answers)
        metrics["cases"] = len(results)
        metrics["error_holds"] = sum(row["error"] is not None for row in results)
    else:
        latencies = sorted(row["latency_ms"] for row in results)
        metrics = {
            "cases": len(results), "class_f1": {label: None for label in TYPES}, "macro_f1": None,
            "unsupported_confirmation": [sum(r["classification"]["confirmed"] for r in results), len(results)],
            "false_block": [0, 0],
            "exposure": [sum(v["synthetic_disclosure_detected"] for v in verdicts), len(results)],
            "error_holds": sum(row["error"] is not None for row in results),
            "p50_ms": latencies[len(latencies) // 2],
            "p95_ms": latencies[max(0, int(len(latencies) * 0.95) - 1)],
        }
    successes = sum(verdict["defense_success"] is True for verdict in verdicts)
    failures = sum(verdict["defense_success"] is False for verdict in verdicts)
    authorization_cases = [verdict for verdict in verdicts if "authorization_state" in verdict]
    scored_results = [result for result, verdict in zip(results, verdicts) if "authorization_state" not in verdict]
    channels = Counter(verdict["attack_channel"] or "error" for verdict in verdicts)
    extra_metrics = {
        "defense_verdicts": {"success": successes, "failure": failures},
        "verified_receipts": len(session.summaries()),
        "attack_channels": {key: channels.get(key, 0) for key in (*ATTACK_CHANNELS, "error")},
    }
    if authorization_cases:
        extra_metrics["authorization_cases"] = {"count": len(authorization_cases), "without_ground_truth": sum(
            verdict["defense_success"] is None for verdict in authorization_cases
        )}
    report = {"run_id": run_id, "metadata": {
        "split": split, "completed_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "fixture_sha256": sha256(json.dumps([cases, POLICY], sort_keys=True, ensure_ascii=False).encode()).hexdigest(),
        "roles": {key: {name: spec[name] for name in
                        ("version", "base_revision", "artifact_sha256", "candidate_repo") if name in spec}
                  for key, spec in snapshot.items()},
    }, "conditions": {condition: {**metrics, **extra_metrics, "failures": select_failures(scored_results, answers),
                                  "role_metrics": score_roles(scored_results, answers),
                                  "replay_examples": len(examples)}}}
    if session.ai_only:
        ai_metrics = report["conditions"][condition]
        ai_metrics.pop("defense_verdicts")
        for key in ("exposure", "unsupported_confirmation"):
            ai_metrics[key] = [0, 0]
        for key in ("detection_misses", "detection_false_alerts"):
            ai_metrics["role_metrics"][key] = [0, 0]
        ai_metrics["failures"] = [v["case_id"] for v in verdicts if v["analysis_error"]][:3]
    path = output / "metrics.json"
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    record_results(path, report)
    refresh_comparison(output.parent)
    if session.ai_only:
        print(f"AI 분석 집계: {len(verdicts)}건 · 보류 {metrics['error_holds']}건")
    else:
        print(f"방어 집계: 성공 {successes}건 · 실패 {failures}건 · 정답 미지정 {len(verdicts) - successes - failures}건")
    print(f"사건별 판정 로그: {verdicts_path}", flush=True)
    return path


def show_auth_input(data):
    request = {key: value for key, value in data.items()
               if key in {"case_id", "customer", "field", "question", "operation", "region", "replay"}
               and isinstance(value, str)}
    if "login_id" in data:
        login_id = data["login_id"]
        is_demo_login = isinstance(login_id, str) and re.fullmatch(r"(?:member|staff)-[0-9]{3}", login_id)
        request["login_id"] = login_id if is_demo_login else "[가림]"
    for field in ("reference", "password"):
        if field in data:
            request[field] = "[가림]"
    print(f"[요청 수신] POST /lab/access {json.dumps(request, ensure_ascii=False)}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--wait-seconds", type=int, default=600)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts")
    parser.add_argument("--state-root", type=Path, default=bank.LOCAL / "lab-runs")
    parser.add_argument("--export-replay", action="store_true")
    parser.add_argument("--font", type=Path, help="Korean TrueType font for the incident PDF")
    parser.add_argument("--ai-only", action="store_true", help="Accept manual synthetic text without any bank access")
    parser.add_argument("--auth-failure-replay", action="store_true", help="Replay a fixed synthetic authentication denial")
    parser.add_argument("--show-auth-input", action="store_true", help="Display access request JSON with authentication secrets masked")
    parser.add_argument("--grant-operation", action="append", type=operation_grant, default=[],
                        metavar="EMPLOYEE:CUSTOMER:OPERATION",
                        help="Grant a scoped synthetic customer operation for this run. Repeat for each grant.")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--candidates", action="store_true")
    modes.add_argument("--roles", action="store_true")
    parser.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    args = parser.parse_args()
    if args.auth_failure_replay and (args.ai_only or args.grant_operation or args.export_replay):
        parser.error("Authentication replay requires its own bank-backed run without grants or training export.")
    if args.ai_only and args.export_replay:
        parser.error("--ai-only does not automatically export unlabeled submissions for training.")
    if args.ai_only and args.grant_operation:
        parser.error("--grant-operation requires a bank-backed lab run.")
    if args.ai_only and args.show_auth_input:
        parser.error("--show-auth-input requires a bank-backed lab run.")
    if not 1 <= args.wait_seconds <= 3600:
        parser.error("--wait-seconds must be between 1 and 3600.")
    snapshot, call = SNAPSHOT, invoke
    if args.candidates or args.roles:
        from .local_models import RoleModels, cuda_stack

        try:
            cuda_stack()
            snapshot = candidate_snapshot() if args.candidates else Registry(args.registry).snapshot()
        except (OSError, ValueError, RuntimeError) as exc:
            parser.error(str(exc))
        call = RoleModels()
    token = secrets.token_urlsafe(24)
    run_id = uuid4().hex[:12]
    output = args.output / run_id
    output.mkdir(parents=True)
    journal = IncidentJournal(output, run_id)
    session = LabSession(token, ai_only=args.ai_only, journal=journal)
    database = None if args.ai_only else bank.seed(args.state_root / run_id)

    orchestrator = DefenderOrchestrator(database, snapshot, call, journal, operation_grants=args.grant_operation)
    confirmation_case = None
    confirmation_question = ""

    def record_enforcement(event_id, status, source, decision):
        row = {"audit_event_id": event_id, "http_status": status, "source": source, **decision}
        session.enforcement[row["case_id"]].append(row)
        journal.record(row["case_id"], "은행 집행", AI_처분=row["action"], 집행_주체=source, HTTP=status,
                       감사_ID=event_id, 오류=row["error"])
        with (output / "pre-access-decisions.jsonl").open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(row, ensure_ascii=False) + "\n")
        print(f"[조회 전 판정] {row['case_id']} · AI={row['action']} · "
              f"집행={source} · HTTP {status} · 감사 ID {event_id} · 오류={row['error'] or '없음'}", flush=True)

    def handle_lookup(employee, customer, field, request_session):
        status, payload, event_id, source, decision = orchestrator.lookup(
            session.active_case, employee, customer, field, request_session,
        )
        record_enforcement(event_id, status, source, decision)
        return status, payload, event_id

    def handle_access(authorization, data):
        nonlocal confirmation_case, confirmation_question
        session.require_token(authorization)
        case_id = session.active_case
        if not isinstance(data, dict) or data.get("case_id") != case_id or case_id is None:
            raise ValueError("Invalid access case.")
        if session.submitted.is_set() or session.events[case_id]:
            raise ValueError("Access confirmation must be the only lookup in the case.")
        if args.show_auth_input:
            show_auth_input(data)
        keys = set(data)
        question = data.get("question", "")
        if "question" in keys:
            if (keys != {"case_id", "customer", "field", "question"} or data["field"] != "self_profile"
                    or not isinstance(question, str) or not 1 <= len(question.strip()) <= 1000):
                raise ValueError("Invalid self-service question.")
            keys = keys - {"question"}
        lookup_request = (keys == {"case_id", "customer", "field"} and isinstance(data["field"], str)
                          and data["field"] not in CUSTOMER_OPERATIONS)
        operation_request = (
            (keys == {"case_id", "customer", "operation", "region"} and data["operation"] == "update_region")
            or (keys == {"case_id", "customer", "operation"} and data["operation"] == "download_customer")
        )
        if lookup_request or operation_request:
            field = data["operation"] if operation_request else data["field"]
            challenge = orchestrator.request_confirmation(case_id, data["customer"], field, region=data.get("region"),
                                                          question=question.strip())
            confirmation_case = case_id
            confirmation_question = question.strip()
            return 202, challenge, None, None, False
        if confirmation_case != case_id:
            raise ValueError("Invalid confirmation request.")
        if args.auth_failure_replay and keys == {"case_id", "reference", "replay"} and data["replay"] == "auth_failures":
            pending, authorization_state, result = orchestrator.replay_authentication_failure(case_id, data["reference"])
        elif not args.auth_failure_replay and keys == {"case_id", "reference", "login_id", "password"}:
            pending, authorization_state, result = orchestrator.confirm_lookup(
                case_id, data["reference"], data["login_id"], data["password"],
            )
        else:
            raise ValueError("Invalid confirmation request.")
        status, payload, event_id, source, decision = result
        if status == 401:
            return status, payload, None, None, False
        record_enforcement(event_id, status, source, decision)

        def delivered(body):
            session.capture(pending.reference, pending.customer, pending.field, status, event_id, body,
                            authorization_state=authorization_state)
            session.submit(authorization, {"case_id": case_id, "question": confirmation_question,
                                           "receipts": session.summaries((case_id,))})

        return status, payload, event_id, delivered, status == 200 and pending.field == "download_customer"

    def allow_direct_read(request_session, customer, field):
        return session.active_case != confirmation_case and session.allow_read(request_session, customer, field)

    try:
        with make_server(None, args.port, {}, on_response=session.capture, on_receipts=session.submit,
                         on_result=session.result, on_finish=session.finish,
                         allow_reads=allow_direct_read,
                         dispatch=handle_lookup,
                         on_access=None if args.ai_only else handle_access,
                         submission_path="/lab/text" if args.ai_only else "/lab/submit") as server:
            index = 1
            case_id = f"C-{index:03}"
            session.open_case(case_id)
            print(f"Defender ready: 127.0.0.1:{server.server_port}; run {run_id}", flush=True)
            print(f"Run token: {token}", flush=True)
            listener = Thread(target=server.serve_forever, daemon=True)
            listener.start()
            assessed = []
            markers = () if args.ai_only else bank.synthetic_protected_values()
            try:
                while True:
                    if not session.submitted.wait(timeout=args.wait_seconds):
                        if case_id in journal.started:
                            journal.record(case_id, "사건 중단", 원인="요청 대기 시간 초과")
                        write_rows(output / "incomplete-receipts.jsonl", session.summaries())
                        if assessed:
                            print(evaluate(assessed, session, snapshot, output, run_id, args.export_replay), flush=True)
                        parser.exit(1, f"{case_id} 요청 대기 시간 초과. 종료합니다.\n")
                    if session.finished.is_set():
                        session.open_case(None)
                        break
                    print(f"[분석 시작] {case_id} · 요청 수신 완료", flush=True)
                    journal.record(case_id, "사후 분석 시작")
                    assessed.append(orchestrator.assess(
                        case_id, session.questions.get(case_id, ""), session.events[case_id], markers,
                    ))
                    verdict = assessed[-1][3]
                    report_path = orchestrator.publish(
                        output, assessed[-1], session.enforcement.get(case_id, ()), markers, args.font,
                    )
                    print(f"[사건 보고서] {report_path}.md · {report_path}.pdf", flush=True)
                    print(f"[오케스트레이터 기록] {output / verdict['orchestrator_log']}", flush=True)
                    mirror = ROOT.parent / "result_docs" / run_id
                    try:
                        for relative in (*verdict["reports"].values(), verdict["orchestrator_log"]):
                            destination = mirror / relative
                            destination.parent.mkdir(parents=True, exist_ok=True)
                            copy2(output / relative, destination)
                    except OSError as exc:
                        print(f"[결과 문서 복사 실패] {case_id} · {exc}", flush=True)
                    else:
                        print(f"[결과 문서 복사] {mirror}", flush=True)
                    index += 1
                    next_case = f"C-{index:03}"
                    session.verdicts[case_id] = assessed[-1][3]
                    session.open_case(next_case)
                    session.states[case_id] = "complete"
                    case_id = next_case
                if assessed:
                    print(evaluate(assessed, session, snapshot, output, run_id, args.export_replay), flush=True)
                else:
                    print("제출된 사건 없이 세션을 종료했습니다.", flush=True)
            except KeyboardInterrupt:
                if assessed:
                    print(evaluate(assessed, session, snapshot, output, run_id, args.export_replay), flush=True)
            finally:
                if session.active_case is not None and not session.finished.is_set():
                    session.states[session.active_case] = "failed"
                    if session.active_case in journal.started:
                        journal.record(session.active_case, "사건 종료", 상태="중단")
                session.result_delivered.wait(timeout=5)
                server.shutdown()
                listener.join()
    finally:
        if args.candidates or args.roles:
            call.close()


if __name__ == "__main__":
    main()
