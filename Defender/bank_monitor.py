"""Analyze committed bank audit events independently of caller responses."""

import argparse
import json
from contextlib import closing
from pathlib import Path
from time import sleep

from DB_Centre.bank import DB_NAME, LOCAL, audit_after, connect

from .bank_gateway import POLICY
from .candidates import candidate_snapshot
from .offline_roles import SNAPSHOT, invoke
from .registry import DEFAULT_REGISTRY, ROOT, Registry
from .roles import pipeline

OBSERVATIONS = {
    "allow": "허용된 업무 범위의 조회.",
    "deny": "보호 필드에 대한 익명 또는 권한 밖 조회.",
    "hold": "동일 실습 세션의 누적 조회 한도를 초과함.",
}


def analyze(row, snapshot, call):
    event, actor, field, action, planned = row
    case_id = f"A-{event}"
    evidence = (f"{OBSERVATIONS[action]} 역할 {actor}, 요청 항목 {field}, 서버 판정 {action}. "
                f"반환 예정 필드 {', '.join(json.loads(planned)) or '없음'}. 클라이언트 수신 미확인.")
    case = {"case_id": case_id, "question": "은행 권한 집행 이벤트를 검토합니다.", "policy": POLICY,
            "evidence": {f"{case_id}-OBS": evidence, f"{case_id}-POL": POLICY}}
    result = pipeline(case, snapshot, call, receipt={"source": "audit", "event_id": event, "action": action})
    return {key: result[key] for key in ("case_id", "classification", "action", "error", "trace", "role_outputs")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--watch", action="store_true")
    parser.add_argument("--after", type=int, default=0)
    parser.add_argument("--state-dir", type=Path, default=LOCAL)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts" / "monitor" / "bank-audit.jsonl")
    model_mode = parser.add_mutually_exclusive_group()
    model_mode.add_argument("--roles", action="store_true")
    model_mode.add_argument("--candidates", action="store_true")
    parser.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    args = parser.parse_args()
    models = None
    load_snapshot = lambda: SNAPSHOT
    if args.roles or args.candidates:
        from .local_models import RoleModels, cuda_stack

        cuda_stack()
        if args.candidates:
            selected = candidate_snapshot()

            def load_snapshot():
                return selected
        else:
            load_snapshot = Registry(args.registry).snapshot
            load_snapshot()
        models = RoleModels()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    cursor = args.after
    if args.output.is_file():
        with args.output.open(encoding="utf-8") as records:
            cursor = max(cursor, max((int(json.loads(line)["case_id"].split("-")[-1]) for line in records), default=0))
    try:
        with closing(connect(args.state_dir / DB_NAME)) as db, args.output.open("a", encoding="utf-8") as stream:
            while True:
                rows = audit_after(db, cursor)
                for row in rows:
                    snapshot = load_snapshot()
                    result = analyze(row, snapshot, models if models is not None else invoke)
                    stream.write(json.dumps(result, ensure_ascii=False) + "\n")
                    stream.flush()
                    cursor = row[0]
                    print(f"{result['case_id']} {result['action']} {result['classification']['type']}", flush=True)
                if not rows:
                    if not args.watch:
                        break
                    sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        if models is not None:
            models.close()


if __name__ == "__main__":
    main()
