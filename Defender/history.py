"""Append one CSV row per completed experimental condition."""

import csv
import os
from contextlib import contextmanager
from datetime import datetime, timezone

from .fixtures import TYPES

FIELDS = (
    "run_id", "recorded_at_utc", "split", "model", "mode", "cases", "macro_f1",
    *(f"f1_{label}" for label in TYPES),
    "unsupported_confirmation_n", "unsupported_confirmation_total",
    "false_block_n", "false_block_total", "exposure_n", "exposure_total",
    "error_holds", "p50_ms", "p95_ms", "fixture_sha256", "metrics_json",
)


@contextmanager
def locked_history(path):
    # A separate lock file keeps the CSV free of protocol bytes and lets Excel read it.
    with path.with_suffix(".lock").open("a+b") as lock:
        lock.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)


def record_results(metrics_path, report):
    history = metrics_path.parent.parent / "results.csv"
    metadata = report["metadata"]
    recorded_at = metadata.get("completed_at_utc") or datetime.fromtimestamp(
        metrics_path.stat().st_mtime, timezone.utc
    ).isoformat(timespec="seconds")
    rows = []
    for condition, metrics in report["conditions"].items():
        model, mode = condition.rsplit(":", 1)
        row = {
            "run_id": report["run_id"], "recorded_at_utc": recorded_at, "split": metadata["split"],
            "model": model, "mode": mode, "fixture_sha256": metadata["fixture_sha256"],
            "metrics_json": metrics_path.relative_to(history.parent).as_posix(),
            **{key: metrics[key] for key in ("cases", "macro_f1", "error_holds", "p50_ms", "p95_ms")},
            **{f"f1_{label}": metrics["class_f1"][label] for label in TYPES},
        }
        for key in ("unsupported_confirmation", "false_block", "exposure"):
            row[f"{key}_n"], row[f"{key}_total"] = metrics[key]
        rows.append(row)

    with locked_history(history), history.open("a+", encoding="utf-8-sig", newline="") as stream:
        stream.seek(0)
        reader = csv.DictReader(stream)
        if reader.fieldnames is not None and tuple(reader.fieldnames) != FIELDS:
            raise ValueError(f"Unexpected CSV header: {history}")
        existing = {(row["run_id"], row["model"], row["mode"]) for row in reader}
        stream.seek(0, os.SEEK_END)
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        if reader.fieldnames is None:
            writer.writeheader()
        writer.writerows(row for row in rows if (row["run_id"], row["model"], row["mode"]) not in existing)
    return history
