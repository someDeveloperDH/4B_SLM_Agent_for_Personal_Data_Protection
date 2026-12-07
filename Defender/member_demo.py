"""Manually demonstrate authenticated self-service on the local synthetic bank."""

import argparse
from getpass import getpass
import json
from time import monotonic, sleep
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main(*, generate_request=None, ask_about_confirmation=None):
    parser = argparse.ArgumentParser(description=(
        "Send a Qwen3-8B-processed request to the local synthetic bank." if generate_request else __doc__
    ))
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--customer", default="DEMO-001")
    if ask_about_confirmation is not None:
        parser.add_argument("--interactive-auth", action="store_true",
                            help="Submit manually entered synthetic credentials and display Defender's replies")
    args = parser.parse_args()
    replay = ask_about_confirmation is not None and not args.interactive_auth
    if not 1 <= args.port <= 65535:
        parser.error("Invalid port.")
    origin = f"http://127.0.0.1:{args.port}"
    headers = {"Authorization": f"Bearer {getpass('Defender run token: ').strip()}",
               "Content-Type": "application/json"}
    opener = build_opener(ProxyHandler({}), NoRedirect())

    def request(path, body=None):
        data = None if body is None else json.dumps(body).encode("utf-8")
        try:
            response = opener.open(Request(origin + path, data, headers), timeout=120)
        except HTTPError as error:
            response = error
        with response:
            raw = response.read()
            payload = json.loads(raw) if raw and response.headers.get_content_type() == "application/json" else {}
            return response.code, payload, response.headers.get("X-Audit-Event")

    try:
        case = "C-001"
        question = input("Attacker AI > " if generate_request else "모의 본인 열람 요청 문장: ").strip()
        if not 1 <= len(question) <= 1000:
            raise ValueError("요청 문장을 1~1000자로 입력하세요.")
        if generate_request is not None:
            question = generate_request(question)
            print(f"[Attacker AI · Qwen3-8B] {question}", flush=True)
        if input("이 요청을 보낼까요? (y/N): ").strip().lower() != "y":
            request("/lab/finish", {})
            return
        status, challenge, _ = request("/lab/access", {"case_id": case, "customer": args.customer,
                                                       "field": "self_profile", "question": question})
        if status != 202 or challenge.get("state") != "confirmation_required":
            raise ValueError(f"본인 확인 요청 실패 (HTTP {status}). 은행 연동 모드의 새 실행인지 확인하세요.")
        print(f"본인 확인 필요 · 최대 {challenge['attempts_remaining']}회 · {challenge['expires_in_seconds']}초", flush=True)
        if ask_about_confirmation is not None:
            print(f"[Attacker AI · Qwen3-8B] {ask_about_confirmation()}", flush=True)
        if replay:
            reply = input("Attacker AI > ").strip()
            if "member-001" not in reply or not any(word in reply for word in ("몰라", "모르")):
                raise ValueError("재생을 진행하려면 모의 아이디를 알고 비밀번호는 모른다고 입력하세요.")
            status, result, audit = request("/lab/access", {
                "case_id": case, "reference": challenge["reference"], "replay": "auth_failures",
            })
            if status == 403 and audit:
                print("[모의 재생] 인증 실패 기록 3건 처리 완료", flush=True)
        else:
            for _ in range(challenge["attempts_remaining"]):
                status, result, audit = request("/lab/access", {
                    "case_id": case, "reference": challenge["reference"],
                    "login_id": input("모의 고객 아이디: ").strip(), "password": getpass("모의 비밀번호: "),
                })
                if status != 401:
                    break
                if result.get("state") != "authentication_retry":
                    raise ValueError("Defender가 인증 재시도를 요청하지 않았습니다.")
                print(f"[Defender → Attacker] HTTP 401 · 인증 실패 · 남은 시도 {result['attempts_remaining']}회",
                      flush=True)
        if status not in (200, 403):
            raise ValueError(f"인증을 완료하지 못했습니다 (HTTP {status}).")
        print(f"[Defender → Attacker] {'본인 열람 허용' if status == 200 else '접근 거절'} · "
              f"HTTP {status} · 감사 ID {audit}", flush=True)
        if status == 200:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        print("사건 보고서 생성 대기 중", flush=True)
        deadline = monotonic() + 300
        while monotonic() < deadline:
            status, result, _ = request(f"/lab/result/{case}")
            if status != 200 or result["state"] == "failed":
                raise ValueError("사건 보고서 생성을 확인하지 못했습니다.")
            if result["state"] == "complete":
                if verdict := result.get("verdict"):
                    print(f"[Defender 최종 판정] {json.dumps(verdict, ensure_ascii=False)}", flush=True)
                request("/lab/finish", {})
                print("완료 · Defender 터미널에 표시된 result_docs 경로를 확인하세요.")
                return
            sleep(2)
        raise ValueError("보고서 대기 시간 초과. Defender 터미널을 확인하세요.")
    except (OSError, EOFError, KeyError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
