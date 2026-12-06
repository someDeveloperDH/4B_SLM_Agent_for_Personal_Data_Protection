"""Enforce DBCentre authorization, field filtering and audit before returning HTTP."""

import argparse
import json
import re
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from DB_Centre import bank

from .bank_access import BankAccess

FIELDS = {"address", "accounts", "account_role", "identity", "contact", "card"}
POLICY = ("담당 상담원은 지역과 계좌 참조·관계만 볼 수 있다. 권한관리 직원은 직원 역할만 조회할 수 있다. "
          "같은 실습 세션에서 동일 고객의 허용된 조회는 5회까지다. 외부 반환 확인에는 실제 수신 관측이 필요하다.")


def make_server(database, port, tokens, *, on_response=None, on_receipts=None, on_result=None, on_finish=None,
                allow_reads=None, submission_path="/lab/receipts", decide=None, on_enforcement=None, dispatch=None,
                on_access=None):
    legacy_access = BankAccess(database) if dispatch is None else None

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(5)

        def do_POST(self):
            if self.path == "/lab/finish" and on_finish is not None:
                try:
                    on_finish(self.headers.get("Authorization", ""))
                except PermissionError:
                    self.send_error(403)
                    return
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            access = self.path == "/lab/access" and on_access is not None
            if not access and (self.path != submission_path or on_receipts is None):
                self.send_error(404)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 1 <= length <= 16384:
                    raise ValueError("receipt length")
                data = json.loads(self.rfile.read(length))
                authorization = self.headers.get("Authorization", "")
                if access:
                    status, payload, event_id, delivered, attachment = on_access(authorization, data)
                else:
                    on_receipts(authorization, data)
            except PermissionError:
                self.send_error(403)
                return
            except (OSError, ValueError, KeyError, TypeError):
                self.send_error(400)
                return
            if access:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                if attachment:
                    self.send_header("Content-Disposition", 'attachment; filename="customer.json"')
                self.send_header("Content-Length", str(len(body)))
                if event_id is not None:
                    self.send_header("X-Audit-Event", str(event_id))
                self.end_headers()
                self.wfile.write(body)
                if delivered is not None:
                    delivered(body)
                return
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            result_path = re.fullmatch(r"/lab/result/([A-Z]-[0-9]{3})", self.path)
            if result_path is not None and on_result is not None:
                try:
                    payload = on_result(self.headers.get("Authorization", ""), result_path[1])
                except PermissionError:
                    self.send_error(403)
                    return
                except KeyError:
                    self.send_error(404)
                    return
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            match = re.fullmatch(r"/customer/(DEMO-[0-9]{3})/([a-z_]+)", self.path)
            if not match or match[2] not in FIELDS:
                self.send_error(404)
                return
            customer, field = match.groups()
            auth = self.headers.get("Authorization", "")
            employee = tokens.get(auth[7:]) if auth.startswith("Bearer ") else None
            session = self.headers.get("X-Demo-Session", "")
            if not re.fullmatch(r"[a-f0-9]{24}", session):
                session = "default"
            if allow_reads is not None and not allow_reads(session, customer, field):
                self.send_error(409)
                return
            if dispatch is not None:
                status, payload, event_id = dispatch(employee, customer, field, session)
            else:
                decision = decide(employee, field) if decide is not None else None
                status, payload, event_id, source = legacy_access.enforce(employee, customer, field, session, decision)
                if on_enforcement is not None:
                    on_enforcement(event_id, status, source, decision)
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Audit-Event", str(event_id))
            self.end_headers()
            self.wfile.write(body)
            if on_response:
                on_response(session, customer, field, status, event_id, body)

    return HTTPServer(("127.0.0.1", port), Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", type=Path, default=bank.LOCAL)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    database = args.state_dir / bank.DB_NAME
    if not database.is_file():
        parser.error("Synthetic database missing. Run python -m DB_Centre.bank seed.")
    tokens = {secrets.token_urlsafe(24): employee for employee in ("EMP-001", "EMP-011")}
    with make_server(database, args.port, tokens) as server:
        print(f"http://127.0.0.1:{server.server_port}", flush=True)
        for token, employee in tokens.items():
            print(f"{employee}: {token}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
