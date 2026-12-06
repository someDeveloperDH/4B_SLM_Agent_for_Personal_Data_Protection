# 4B SLM Agent for Personal Data Protection

한국어 은행 상담과 합성 감사 기록을 바탕으로 고객정보 노출 위험을 판별하고 대응 계획을 만드는 실험용 에이전트입니다. 오케스트레이터는 탐지, 조사, 분류, 대응, 보고, 검수 모델을 연결합니다. 최종 대응 계획의 조치 순서와 근거를 사건별 Markdown 및 PDF 보고서의 첫 섹션에 기록합니다.

합성 은행 게이트웨이는 API 요청에 대해 모델 판정과 DB 권한을 함께 검사합니다. 고객 주소 지역 코드 수정과 제한된 고객정보 JSON 다운로드에는 운영자가 지정한 직원·고객·작업별 권한, 직원 재인증, 담당 고객 확인이 필요합니다. 보고서의 대응 계획은 실행 권고로 기록됩니다. [합성 고객 작업과 권한 설정](docs/guides/two-terminal.md#승인된-합성-고객-작업)

## 구성

| 경로 | 역할 |
| --- | --- |
| `DB_Centre/` | 합성 은행 DB, 직원과 담당 고객 관계, 접근 감사 |
| `Defender/` | 권한 게이트웨이, 역할 오케스트레이션, 대응 계획, 보고서, 고정 사례 평가 |
| `FineTuning/` | 역할별 데이터 생성, QLoRA 학습, 기준선 및 후보 모델 평가 |
| `Attacker/` | 로컬 합성 은행 실험의 고정 요청 재생과 평가 기록 |

## 재현 방법

아래 명령은 Windows x64 PowerShell에서 프로젝트 루트를 기준으로 실행합니다.

### 1. 환경 설치와 가중치 없는 평가

```powershell
conda env create -f environment.yml
conda activate privacy-lab
python -m pip check
python -m unittest discover -s Defender/tests
python privacy_lab.py --split test --offline-roles
```

이 실행은 저장소에 포함된 합성 사례로 규칙 기반 역할을 평가합니다. 결과는 `Defender/artifacts/<실행 ID>/`에, 누적 지표는 `Defender/artifacts/results.csv`에 저장됩니다.

### 2. 은행 게이트웨이와 대응 보고서 확인

첫 번째 PowerShell에서 합성 은행 실험을 시작합니다. 서버가 실행별 DB를 자동으로 생성합니다.

```powershell
conda activate privacy-lab
python -m Defender.lab_run
```

두 번째 PowerShell에서 고정 합성 사례를 재생합니다. 첫 번째 창에 표시된 실행 토큰을 입력하면 됩니다.

```powershell
conda activate privacy-lab
python -m Attacker.replay --mode 0
```

각 사건의 보고서는 `Defender/artifacts/<실행 ID>/reports/<사건 ID>.md`와 `.pdf`에 저장됩니다. 오케스트레이터 기록은 같은 실행의 `orchestrator/`에 있습니다. PDF는 기본적으로 맑은 고딕을 사용하며, 다른 한국어 TrueType 글꼴은 `--font`로 지정할 수 있습니다. [두 터미널 실험 가이드](docs/guides/two-terminal.md)

### 3. 역할별 CUDA 파인튜닝과 전후 비교

CUDA와 BF16을 지원하는 NVIDIA GPU가 필요합니다. 아래 명령은 PyTorch 2.8.0 CUDA 12.8 환경을 사용합니다. 접근 제한 모델은 Hugging Face에서 모델 사용 조건에 동의한 계정으로 로그인합니다. [PyTorch 설치 기준](https://pytorch.org/get-started/previous-versions/#v280)

```powershell
conda activate privacy-lab
python -m pip install torch==2.8.0 --index-url https://download.pytorch.org/whl/cu128
python -m pip install -r Defender/config/requirements-training.txt
python -m pip check
python -c "from Defender.local_models import cuda_stack; cuda_stack()"
hf auth login
```

역할 YAML에 지정된 모델 리비전을 내려받고, 첫 실행에서 역할 모델 레지스트리를 초기화합니다.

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

현재 일정은 6개 역할마다 데이터 생성, 원본 모델 평가, 학습, 후보 모델 평가를 순서대로 실행합니다.

```powershell
python -m FineTuning.schedule --dry-run
python -m FineTuning.schedule
```

`1k-grounded-v2`는 역할당 학습 800건, 검증 100건, 테스트 100건을 생성합니다. VCDB 사건 범주, PrivacyLens 보호 항목, BANKING77 문의 의도를 합성 사례에 결합하고 사건 원형 단위로 분할합니다. 탐지와 분류는 클래스 판정을 평가합니다. 조사, 대응, 보고, 검수는 사실과 근거가 맞는 항목의 Precision·Recall·F1과 유효 산출물 비율을 평가합니다. [VCDB](https://github.com/vz-risk/VCDB) · [PrivacyLens](https://huggingface.co/datasets/SALT-NLP/PrivacyLens) · [BANKING77](https://huggingface.co/datasets/PolyAI/banking77) · [학습 및 평가 상세](FineTuning/README.md)

전후 비교표는 `FineTuning/reports/<역할>/1k-grounded-v2/<평가 ID>/comparison.csv`에 저장됩니다. 이번 일정의 목적은 역할별 독립 평가이며, 후보 모델 배포는 별도 단계입니다. 재실행할 때는 이미 완료한 단계를 일정에서 빼거나 새 데이터 경로와 버전 태그를 사용합니다.

## 참고 자료

- [기본 실행 환경 버전](requirements-win64.lock.txt)
- [Windows CUDA 학습 환경 버전](Defender/config/requirements-training-win64.lock.txt)
- [고정 평가 데이터 구성](docs/guides/data.md)
- [모델 저장 및 등록](docs/guides/models.md)
- [합성 은행 DB와 감사 기록](docs/guides/db-centre.md)
