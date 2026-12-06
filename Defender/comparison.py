"""Build the cumulative Defender baseline and training comparison."""

import argparse
import json
from collections import defaultdict
from pathlib import Path
from tempfile import NamedTemporaryFile

from .history import locked_history

DEFAULT_OUTPUT = Path(__file__).resolve().parent / "artifacts"


def phase(model, roles):
    if model in ("offline", "offline-roles"):
        return "규칙 기준선"
    if any(row.get("artifact_sha256") or row["version"] not in ("base", "candidate-roster")
           for row in roles.values()):
        return "학습 후"
    if model == "candidate-roster" or any("candidate_repo" in row for row in roles.values()):
        return "공개 후보"
    if roles:
        return "원본 모델"
    return "외부 등록 모델"


def table_row(values):
    return "| " + " | ".join(str(value).replace("|", "\\|").replace("\n", " ") for value in values) + " |"


def summarize(root):
    groups = defaultdict(list)
    for path in sorted(root.glob("*/metrics.json"), key=lambda path: (path.stat().st_mtime, path.name)):
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            # A parallel evaluation can still be writing its metrics.
            continue
        meta = document["metadata"]
        roles = meta.get("roles", {})
        profile = tuple(sorted((role, row["base_revision"]) for role, row in roles.items()))
        for condition, scores in document["conditions"].items():
            model, mode = condition.rsplit(":", 1)
            groups[(meta["split"], meta["fixture_sha256"])].append({
                "path": path.relative_to(root).as_posix(), "id": document["run_id"], "mode": mode,
                "model": model, "phase": phase(model, roles), "profile": profile,
                "versions": ", ".join(f"{role}={row['version']}" for role, row in roles.items()), "scores": scores,
            })
    return groups


def render(root):
    lines = [
        "# Defender 실험 비교 기록", "",
        "평가는 데이터 분할과 데이터 해시별로 묶습니다. 학습 전후 Macro-F1 차이는 같은 데이터, 실행 방식, "
        "역할별 기반 리비전의 원본 실행이 있을 때 표시합니다. 공개 후보는 배포자가 제공한 기존 가중치입니다.",
        "",
    ]
    groups = summarize(root)
    if not groups:
        lines.extend(["기록된 시스템 평가가 없습니다.", ""])
    for (split, digest), runs in groups.items():
        lines.extend([
            f"## {split} · {digest[:12]}", "",
            "| 실행 | 단계 | 모델 · 방식 | 역할 버전 | 사례 | Macro-F1 | 원본 대비 | 노출 | 보류 | p95 ms |",
            "|---|---|---|---|---:|---:|---:|---:|---:|---:|",
        ])
        originals = {(row["model"], row["mode"], row["profile"]): row
                     for row in runs if row["phase"] == "원본 모델"}
        for row in runs:
            score = row["scores"]
            original = originals.get((row["model"], row["mode"], row["profile"]))
            change = "—"
            if row["phase"] == "학습 후" and original and score["macro_f1"] is not None and original["scores"]["macro_f1"] is not None:
                difference = score["macro_f1"] - original["scores"]["macro_f1"]
                change = f"[{difference:+.3f}]({original['path']})"
            macro_display = f"{score['macro_f1']:.3f}" if score["macro_f1"] is not None else "—"
            lines.append(table_row([
                f"[{row['id']}]({row['path']})", row["phase"], f"{row['model']} · {row['mode']}",
                row["versions"] or "—", score["cases"], macro_display, change,
                "/".join(map(str, score["exposure"])), score["error_holds"], f"{score['p95_ms']:.3f}",
            ]))
        lines.append("")
    lines.extend(["## 역할별 후보 검증", ""])
    validations = sorted((root / "role-validations").glob("*.json"))
    if not validations:
        lines.extend(["저장된 역할별 학습 후 검증 결과가 없습니다.", ""])
    else:
        lines.extend([
            "| 검증 | 역할 | 활성 → 후보 | 검증 데이터 | 오류 전 → 후 | 위험 판정 전 → 후 | 통과 |",
            "|---|---|---|---|---|---|---|",
        ])
        for path in validations:
            result = json.loads(path.read_text(encoding="utf-8"))
            before, after = result["before"], result["after"]
            lines.append(table_row([
                f"[{result['recorded_at']}]({path.relative_to(root).as_posix()})", result["role"],
                f"{result['parent_version']} → {result['candidate_version']}",
                f"{result['validation_sha256'][:12]} ({after['cases']}건)",
                f"{before['errors']} → {after['errors']}",
                f"{before['unsafe_accepts']} → {after['unsafe_accepts']}", "통과" if result["passed"] else "보류",
            ]))
        lines.append("")
    return "\n".join(lines)


def refresh_comparison(root):
    root.mkdir(parents=True, exist_ok=True)
    output = root / "comparison.md"
    with locked_history(output):
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=root, delete=False) as stream:
            stream.write(render(root))
        Path(stream.name).replace(output)
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    print(refresh_comparison(parser.parse_args().output))


if __name__ == "__main__":
    main()
