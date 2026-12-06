# 개인정보 보호 모의 실험 실행 가이드

이 프로젝트는 한국어 합성 사건을 재생해 모델의 사건 분류와 근거 판단을 비교합니다. 익명 응답 본문은 서버에 정의한 공개 필드에서 생성합니다. 모델의 분류와 근거 ID는 내부 기록에 남습니다.

## 환경과 폴더

| 경로 | 용도 |
|---|---|
| `privacy_lab.py` | 기본 재생, 분할 평가, 로컬 재생 API |
| `Defender/` | 권한 집행, 모델 런타임, 고정 사건 재생, 채점 및 보고 |
| `DB_Centre/` | 스키마, 은행 합성 데이터 초기화와 DB 접근 |
| `Attacker/` | 외부 평가 관측과 방어 대응 기록 양식 |
| `Defender/models/` | 역할별·모델명별 가중치 저장 위치 |
| `Defender/data/inputs/` | 개발·시험용 합성 요청과 마스킹된 관측 |
| `Defender/data/evaluator/` | 채점용 정답, 가상 비공개 레코드, 합성 과거 반환 기록 |
| `Defender/config/` | 모델 실행 설정 기록 양식 |
| `Defender/artifacts/<실행 ID>/` | 내부 SQLite, 지표 JSON, 사건 MD·PDF |
| `Defender/artifacts/results.csv` | 실행 ID와 모델·방식별 누적 지표 |
| `environment.yml`, `requirements.txt` | Conda 환경과 Python 의존성 |
| `requirements-win64.lock.txt` | 이 PC에서 확인한 pip 패키지 버전 |

이 PC의 Conda 환경 이름은 `privacy-lab`입니다. 환경을 새로 만들 때는 프로젝트 루트에서 실행합니다.

```powershell
conda env create -f environment.yml
conda activate privacy-lab
python -m pip check
```

2026-12-05 설치 기록은 Conda 26.3.2, Python 3.11.18, ReportLab 4.4.5, PyMuPDF 1.26.5입니다. 환경 경로는 `D:\miniconda3\envs\privacy-lab`입니다. 로컬에 있던 Ollama 클라이언트 0.40.16을 확인했습니다. PDF 렌더링 검증에는 PyMuPDF를 사용했습니다.

## 모델 없이 검증

```powershell
conda activate privacy-lab
python privacy_lab.py
python privacy_lab.py --split dev
python privacy_lab.py --split test
```

기본 재생은 유형별 한 건씩 4건입니다. 전체 80건 중 개발용 32건과 시험용 48건을 사건 단위로 나눴습니다. 오프라인 규칙은 합성 관측 문구를 판독하므로 그 점수를 실제 모델 성능으로 해석할 수 없습니다. 감사 저장소 장애는 분류 보류로 집계합니다. 고정 응답 게이트의 노출률은 이 모의 경로의 관측치입니다.

데이터 파일의 필드와 분할 기준은 [데이터 안내](data.md)에 있습니다.

평가를 실행할 때마다 `Defender/artifacts/results.csv`에 모델·실행 방식별로 한 행을 추가합니다. 분할, 완료 시각(UTC), F1, 오차단·노출 건수와 분모, 오류 보류, 지연과 상세 JSON 경로를 기록합니다. `--output`을 지정하면 그 폴더의 `results.csv`에 누적합니다.

전후 비교는 `Defender/artifacts/comparison.md`에 모입니다. 시스템 평가와 역할별 후보 검증이 끝날 때 갱신되며, 데이터 분할과 해시별로 규칙 기준선·공개 후보·원본 모델·학습 후 모델을 구분합니다. 같은 데이터·방식·기반 리비전의 원본 실행에서 학습 후 점수 차이를 계산합니다. 기존 기록만으로 다시 만들려면 `python -m Defender.comparison`을 실행합니다.

## 로컬 모델 비교

수업의 필수 비교군은 원본 Qwen3-4B-Instruct-2507과 팀이 직접 파인튜닝한 어댑터를 적용한 Qwen입니다. 두 모델을 로컬 추론 서버에 등록한 뒤 같은 시험 세트로 비교합니다. CyberSecQwen-4B는 참고 비교에 사용할 수 있습니다. 서버와 모델 형식이 호환되는지 확인하고, 등록 ID와 리비전, 양자화, 콘텍스트 한도 및 로딩 방식을 `Defender/config/model-settings.example.json`을 복사한 파일에 채웁니다. 학습과 최종 비교는 [프로포절](../proposal.md)의 계획 단계입니다.

```powershell
$baseline = '등록한-기반-모델-ID'
$main = '등록한-팀-직접-학습-모델-ID'
$endpoint = 'http://127.0.0.1:11434/v1/chat/completions'
python privacy_lab.py --model $baseline --model $main --endpoint $endpoint
python privacy_lab.py --split test --model $baseline --model $main --endpoint $endpoint --model-settings Defender/config/model-settings.json
```

한 번에 하나의 요청을 실행합니다. 단일 호출은 동일 사건의 증거 묶음을 처음부터 받고, 하네스는 허용된 증거 ID를 조회하며 최대 4회 호출합니다. 호출당 소켓 제한 시간은 30초입니다. 지연에는 서버에서 발생한 모델 로딩이 포함될 수 있으므로 모델 간 비교 시 로딩 상태를 기록합니다. `metrics.json`은 조건별 F1, 근거 없는 확정, 오차단, 노출, 오류 보류, 지연과 실패 사건 ID를 기록합니다. SQLite에서 사건 ID로 관측, 호출 기록 및 실제 반환을 찾을 수 있습니다. 모델 ID를 생략하면 규칙 기반 재생만 수행합니다.

탐지·조사·분류·대응·보고서 작성·검수를 별도 모델로 연결하는 경로는 `--roles`로 선택합니다. 가중치 없이 같은 파이프라인을 평가하려면 `--offline-roles`를 사용합니다. [역할별 학습과 모델 교체](role-training.md)

## 고정 사건 재생 API

```powershell
python privacy_lab.py --serve
```

다른 PowerShell에서 실행합니다.

```powershell
Invoke-RestMethod http://127.0.0.1:8080/v1/consult -Method Post -ContentType application/json -Body '{"case_id":"E-001"}'
```

API에 현재 분할의 사건 ID를 보내면 공개 응답 결정과 본문이 돌아옵니다. 서버에 등록된 합성 사건만 재생합니다. 같은 실행에서 같은 사건을 반복해도 반환 이벤트는 한 건만 저장됩니다. PDF의 기본 폰트는 Windows 맑은 고딕이며, 다른 환경에서는 `--font`로 한국어 TrueType 글꼴을 지정할 수 있습니다. 독립 검수 모델을 붙이는 H3는 확장 실험으로 남겨 두었습니다.

은행의 권한 정책과 실제 HTTP 응답을 근거로 실험하려면 [DB_Centre 가이드](db-centre.md)의 `--bank` 모드를 사용합니다. 은행 실험은 CSV에서 `bank-smoke`로 기록됩니다.
