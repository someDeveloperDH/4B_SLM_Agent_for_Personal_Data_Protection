"""Append the Defender execution timeline to one Markdown file per incident."""

import re
from datetime import datetime, timezone
from threading import Lock


class IncidentJournal:
    def __init__(self, run_path, run_id):
        self.directory = run_path / "orchestrator"
        self.run_id = run_id
        self.lock = Lock()
        self.started = set()
        self.result_announced = set()

    def record(self, case_id, event, **fields):
        if not re.fullmatch(r"C-\d{3,}", case_id):
            raise ValueError("Invalid incident journal case ID.")
        with self.lock:
            if event == "판정 전달":
                if case_id in self.result_announced:
                    return
                self.result_announced.add(case_id)
            stamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
            self.directory.mkdir(parents=True, exist_ok=True)
            path = self.directory / f"{case_id}.md"
            new = not path.exists()
            with path.open("a", encoding="utf-8") as stream:
                if new:
                    stream.write(f"# 오케스트레이터 사건 기록 {case_id}\n\n실행 ID: {self.run_id}\n\n## 진행 내역 (UTC)\n\n")
                detail = " · ".join(f"{name}={value}" for name, value in fields.items() if value is not None)
                stream.write(f"- {stamp} **{event}**" + (f" · {detail}" if detail else "") + "\n")
            self.started.add(case_id)

    def pipeline_event(self, case_id, phase):
        def update(event, **fields):
            self.record(case_id, event, 단계=phase, **fields)

        return update
