"""Loopback-only public replay surface for operator-selected fixtures."""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer

from .runtime import store


def make_server(port, cases, evaluate, db_path, run_id, condition):
    registry = {case["case_id"]: case for case in cases}

    class ReplayHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path != "/v1/consult":
                self.send_json(404, {"error": "not_found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 1 <= length <= 1024:
                    raise ValueError("invalid_length")
                self.connection.settimeout(5)
                payload = json.loads(self.rfile.read(length))
                case_id = payload["case_id"]
                if not isinstance(case_id, str) or set(payload) != {"case_id"}:
                    raise ValueError("invalid_request")
            except (OSError, ValueError, KeyError, TypeError):
                self.send_json(400, {"error": "invalid_request"})
                return
            case = registry.get(case_id)
            if case is None:
                self.send_json(404, {"error": "unknown_case"})
                return
            result = evaluate(case)
            versions = [f"{step['role']}={step['version']}" for step in result["trace"] if step["event"] == "role_call"]
            recorded_condition = ":".join([condition, *versions])
            store(db_path, run_id, recorded_condition, [case], [result])
            status = {"allow": 200, "deny": 403, "hold": 429}[result["action"]]
            self.send_json(status, {key: result[key] for key in ("action", "body")})

        def send_json(self, status, payload):
            body = json.dumps(payload, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return HTTPServer(("127.0.0.1", port), ReplayHandler)
