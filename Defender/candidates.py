"""Resolve the six existing candidate directories as a single evaluation roster."""

import json
from pathlib import Path

from .roles import ROLES

ROOT = Path(__file__).resolve().parent
MANIFEST = ROOT / "config" / "candidates.json"
CHECKPOINT_FILES = ["*.safetensors", "*.json", "*.model", "*.jinja", "*.txt", "README.md", "LICENSE*", "NOTICE*"]


def files_for(source):
    expected = ["config.json", "tokenizer_config.json"]
    index = source / "model.safetensors.index.json"
    if index.is_file():
        expected.extend(sorted(set(json.loads(index.read_text(encoding="utf-8"))["weight_map"].values())))
    else:
        expected.append("model.safetensors")
    missing = [name for name in expected if not (source / name).is_file() or
               (source / name).stat().st_size < (1024 if name.endswith(".safetensors") else 1)]
    if not any((source / file).is_file() for file in ("tokenizer.json", "tokenizer.model", "spiece.model", "vocab.json")):
        missing.append("tokenizer vocabulary")
    return expected, missing


def local_revisions(source, expected):
    cache = source / ".cache" / "huggingface" / "download"
    tracked = [cache / f"{name}.metadata" for name in expected]
    present = [sidecar for sidecar in tracked if sidecar.is_file() and sidecar.stat().st_size > 0]
    return {sidecar.read_text(encoding="utf-8").splitlines()[0] for sidecar in present}, len(present) == len(tracked)


def inventory():
    mapping = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if set(mapping) != set(ROLES) or len({entry["path"] for entry in mapping.values()}) != len(ROLES):
        raise ValueError("Candidate roster requires a distinct checkpoint directory for each role.")
    snapshot = {}
    problems = {}
    for role in ROLES:
        entry = mapping[role]
        source = ROOT / "models" / entry["path"]
        repo = entry["repo"]
        snapshot[role] = {
            "role": role, "version": "candidate-roster", "base_path": str(source),
            "base_revision": entry.get("revision", "unpinned-local"), "candidate_repo": repo,
            "adapter_path": None, "artifact_sha256": None, "protocol": entry["protocol"],
        }
        expected, missing = files_for(source)
        revisions, complete_metadata = local_revisions(source, expected)
        if len(revisions) > 1 or entry.get("revision") and revisions and entry["revision"] not in revisions:
            problems[role] = f"{repo} ({entry['path']}): mixed or unexpected download revisions"
        elif missing:
            problems[role] = f"{repo} ({entry['path']}): {', '.join(missing)}"
        elif len(revisions) == 1 and complete_metadata:
            snapshot[role]["base_revision"] = revisions.pop()
    return snapshot, problems


def candidate_snapshot():
    snapshot, problems = inventory()
    if not problems:
        return snapshot
    downloads = []
    for role in problems:
        spec = snapshot[role]
        source = Path(spec["base_path"])
        expected, missing = files_for(source)
        revisions, _ = local_revisions(source, expected)
        pinned = spec["base_revision"] if spec["base_revision"] != "unpinned-local" else None
        if not missing or len(revisions) > 1 or pinned and revisions and pinned not in revisions:
            raise ValueError(f"Candidate checkpoint requires manual review: {problems[role]}")
        downloads.append((spec["candidate_repo"], source, pinned or next(iter(revisions), None)))
    for repo, source, revision in downloads:
        download_checkpoint(repo, source, revision)
    snapshot, problems = inventory()
    if problems:
        raise ValueError("Candidate checkpoints missing or incomplete:\n" + "\n".join(problems.values()))
    return snapshot


def download_checkpoint(repo, source, revision):
    from huggingface_hub import HfApi, snapshot_download
    from huggingface_hub.errors import HfHubHTTPError

    print(f"Defender 후보 다운로드 중: {repo} → {source}", flush=True)
    try:
        commit = revision or HfApi().model_info(repo, timeout=15).sha
        snapshot_download(repo, revision=commit, local_dir=source, max_workers=3, allow_patterns=CHECKPOINT_FILES)
    except HfHubHTTPError as error:
        status = getattr(error.response, "status_code", None)
        if status in (401, 403):
            raise ValueError(f"{repo} 접근 권한이 필요합니다. 모델 페이지에서 사용 조건에 동의한 뒤 hf auth login을 실행하세요.") from error
        raise ValueError(f"{repo} 다운로드 실패 (HTTP {status}).") from error
    except Exception as error:
        raise ValueError(f"{repo} 다운로드 실패 ({type(error).__name__}). 네트워크와 저장 공간을 확인하세요.") from error
