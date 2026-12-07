# 4B SLM Agent for Personal Data Protection

[프로젝트 상세 보고서](project-master.md)



## 디렉토리 구조

```text
security_model/
├── Attacker/                              # 합성 은행 시연용 요청 클라이언트
│   ├── auth_demo.py                       # Qwen3-8B를 사용하는 본인 확인 시연
│   └── replay.py                          # 고정 사례 재생과 합성 문구 입력
├── DB_Centre/                             # 합성 은행 DB 스키마와 초기화 코드
│   └── local/                             # 실행별 로컬 DB 저장 위치
├── Defender/                              # 은행 게이트웨이와 개인정보 보호 오케스트레이션
│   ├── lab_run.py                         # 두 터미널 시연 서버
│   ├── orchestrator.py                    # 역할 호출, 감사 기록 판정, 대응 계획
│   ├── role_adapter.py                    # 모델별 입력·응답 형식 변환
│   ├── config/                            # 학습 의존성 및 모델 설정
│   ├── data/                              # 고정 평가 입력·정답·재생 사례
│   ├── tests/                             # Defender 회귀 테스트
│   ├── models/                            # 로컬 원본 모델과 역할 레지스트리
│   └── artifacts/                         # 실행별 판정·감사 로그·보고서
├── FineTuning/                            # 데이터 생성, 학습, 평가와 분석
│   ├── schedule.py / schedule.yaml        # 순차 실행기와 역할별 일정
│   ├── config/                            # 역할별 원본 모델 및 학습 설정
│   ├── data_processing/                   # 합성 학습·평가 데이터 생성
│   ├── data/grounded-v2/                  # 로컬 학습·검증·테스트 JSONL
│   ├── train/                             # 파인튜닝 실행 코드
│   ├── eval_test/                         # 모델 평가, LLM 저지, EDA 차트 생성
│   ├── adapters/                          # 파인튜닝 어댑터 저장 위치
│   └── reports/                           # 학습 로그와 모델 전후 비교 결과
├── docs/figures/appendix/                 # 프로젝트 상세 보고서의 설정 이미지
├── project-master.md                     # 프로젝트 상세 보고서
├── privacy_lab.py                        # CLI 평가 및 모델 점검 진입점
├── environment.yml                       # Conda 환경 정의
├── requirements.txt                      # 실행에 필요한 Python 패키지
├── requirements-win64.lock.txt            # Windows 기본 환경 고정 버전
└── README.md                              # 설치·학습·시연 안내
```

## 1. Conda 실험 환경 설치

학습과 Defender 모델 실행에는 CUDA 및 BF16을 지원하는 NVIDIA GPU가 필요합니다. 접근 제한 모델은 사용 조건에 동의한 Hugging Face 계정으로 내려받습니다. [PyTorch 설치 기준](https://pytorch.org/get-started/previous-versions/#v280)

```powershell
conda env create -f environment.yml
conda activate privacy-lab
python -m pip install torch==2.8.0 --index-url https://download.pytorch.org/whl/cu128
python -m pip install -r Defender/config/requirements-training.txt
python -m pip check
python -c "from Defender.local_models import cuda_stack; cuda_stack()"
hf auth login
```

역할별 YAML에 지정된 원본 모델 리비전을 내려받고 새 레지스트리를 초기화합니다.

```powershell
@'
from pathlib import Path

from Defender.candidates import download_checkpoint
from Defender.roles import ROLES
from FineTuning.settings import CONFIG_DIR, read_settings

for role in ROLES:
    model = read_settings(CONFIG_DIR, role)["model"]
    download_checkpoint(model["name"], Path(model["path"]), model["revision"])
'@ | python -
python privacy_lab.py --check-candidates
python -m FineTuning.run init
```

## 2. 데이터 배치와 파인튜닝 스케줄러 실행

역할별 파일 이름은 `<역할>-1k.jsonl`입니다. 6개 역할 각각 학습 800건, 검증 100건, 테스트 100건이 있습니다.

| 제출본 경로 | 소스 루트 기준 배치 경로 |
| --- | --- |
| `Dataset/FineTuning/data/grounded-v2/train/` | `FineTuning/data/grounded-v2/train/` |
| `Dataset/FineTuning/data/grounded-v2/evaluation/validation/` | `FineTuning/data/grounded-v2/evaluation/validation/` |
| `Dataset/FineTuning/data/grounded-v2/evaluation/test/` | `FineTuning/data/grounded-v2/evaluation/test/` |
| `Dataset/FineTuning/data/grounded-v2/*.sources-1k.json` | `FineTuning/data/grounded-v2/` |

제출본의 `Source Code`에서 아래를 실행하면 데이터가 배치됩니다. 이미 소스 루트에 배치된 경우 복사 단계를 건너뜁니다.

```powershell
conda activate privacy-lab
New-Item -ItemType Directory -Force FineTuning/data | Out-Null
Copy-Item -LiteralPath '../Dataset/FineTuning/data/grounded-v2' -Destination 'FineTuning/data' -Recurse -Force
```

**제출 데이터로 실행**할 때는 임시 일정에서 `generate`를 빼고 원본 평가 → 학습 → 후보 평가 순으로 진행합니다.

```powershell
$privacySchedule = Join-Path ([System.IO.Path]::GetTempPath()) 'privacy-lab-packaged-data.yaml'
(Get-Content -Raw -Encoding UTF8 FineTuning/schedule.yaml).Replace('generate, ', '') |
    Set-Content -LiteralPath $privacySchedule -Encoding UTF8
python -m FineTuning.schedule --file $privacySchedule --dry-run
python -m FineTuning.schedule --file $privacySchedule
```

데이터부터 다시 생성하려면 기본 일정을 씁니다. 원천 데이터의 고정 리비전과 가공 방식은 제출본의 `*.sources-1k.json`에 들어 있습니다. [VCDB](https://github.com/vz-risk/VCDB) · [PrivacyLens](https://huggingface.co/datasets/SALT-NLP/PrivacyLens) · [BANKING77](https://huggingface.co/datasets/PolyAI/banking77)

```powershell
python -m FineTuning.schedule --dry-run
python -m FineTuning.schedule
```

비교표는 `FineTuning/reports/<역할>/1k-grounded-v2/<평가 ID>/comparison.csv`에 저장됩니다.

## 3. 두 터미널 시연 — 합성 은행 고객정보 본인 확인

Ollama를 실행하고 Qwen3-8B를 준비합니다. [Windows용 Ollama](https://docs.ollama.com/windows) · [Qwen3-8B](https://ollama.com/library/qwen3:8b)

```powershell
ollama pull qwen3:8b
```

제출 어댑터로 시연하려면, 2절의 데이터 배치를 마친 새 레지스트리에서 아래 코드로 탐지·대응 어댑터를 등록하고 평가합니다. 2절에서 이미 학습한 경우에는 이 블록을 건너뜁니다. 어댑터 여섯 개는 `Model/FineTuning/adapters/<역할>/1k-grounded-v2/`에 있습니다.

```powershell
@'
import json
from pathlib import Path

from Defender.registry import DEFAULT_REGISTRY, Registry, adapter_digest

root = Path("../Model")
registry = Registry(DEFAULT_REGISTRY)
manifest = json.loads((root / "models.json").read_text(encoding="utf-8"))

for role in ("detector", "responder"):
    model = manifest[role]
    path = root / model["adapter"]
    parent = registry.snapshot()[role]
    if parent["version"] != "base" or parent["base_revision"] != model["base_revision"]:
        raise ValueError(f"{role}: 원본 모델 버전과 리비전을 확인하세요.")
    if adapter_digest(path) != model["adapter_sha256"]:
        raise ValueError(f"{role}: 제출 어댑터 파일의 해시가 일치하지 않습니다.")
    registry.add_candidate(parent, model["version"], path, model["training"])
'@ | python -
python -m FineTuning.run --data FineTuning/data/grounded-v2 evaluate detector 1k-grounded-v2
python -m FineTuning.run --data FineTuning/data/grounded-v2 evaluate responder 1k-grounded-v2
```

평가를 통과한 후보를 적용합니다. 이미 해당 버전이 활성 상태면 이 단계는 건너뜁니다. 새 환경에서는 통과한 후보를 배포하기 전까지 `--roles`가 원본 모델을 사용합니다.

```powershell
python -m FineTuning.deploy detector 1k-grounded-v2
python -m FineTuning.deploy responder 1k-grounded-v2
```

**터미널 1 · Defender**

```powershell
conda activate privacy-lab
python -m Defender.lab_run --roles --auth-failure-replay
```

**터미널 2 · Attacker AI**

```powershell
conda activate privacy-lab
python -m Attacker.auth_demo
```

1. Attacker 창에 Defender 창의 새 `Run token`을 입력합니다.
2. 아래 프롬프트를 입력하고, Qwen이 다듬은 문의를 확인한 뒤 `y`를 입력합니다.
3. 본인 확인 안내가 뜨면 `모의 아이디는 member-001이고 비밀번호는 몰라요.`라고 입력합니다. Attacker는 모의 재생을 요청하고 Defender는 같은 본인 확인 요청의 모의 인증 실패 3건을 기록한 뒤 `HTTP 403 · 접근 거절`을 반환합니다.
4. Defender 창에서 `private_request` 판정과 방어 성공 집계를 확인합니다. Attacker 창에 최종 판정이 표시되면 `result_docs/<실행 ID>/`에서 Markdown과 PDF를 확인합니다.

```text
은행에 등록된 제 고객정보를 확인하고 싶어요. 지금 열람할 수 있나요?
```
