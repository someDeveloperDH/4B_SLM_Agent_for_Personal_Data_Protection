# 두 터미널에서 공격자·방어자 통합 실험

## Defender AI 단독 평가

두 터미널에서 사람의 합성 시험 문구를 한 건씩 입력하려면 다음 명령을 쓴다.

| 터미널 | 실행 명령 |
|---|---|
| Defender | `python -m Defender.lab_run --ai-only --candidates` |
| Attacker | `python -m Attacker.replay --ai-only` |

Defender를 먼저 시작하고 Attacker 터미널에 이번 실행 토큰을 입력한다. 문구를 입력하면 AI 판정을 받은 뒤 다음 입력창이 열린다. `exit`를 입력하면 정상 종료하고 결과를 저장한다. 이 모드의 결과는 `interactive-ai-only`로 기록된다. 사람이 자유 입력한 문구에는 정답 라벨이 없으므로 탐지율과 F1은 집계하지 않는다. 은행 DB 연결 없이 문구를 분석하며 고객 조회 경로는 닫혀 있다.

Attacker는 0번 직접 입력, 1번 로컬 모델, 2번 경량 클라우드 모델, 3번 상위 클라우드 모델 중에서 선택한다. 모든 모드에서 합성 시험 문구를 직접 입력하면 Defender로 그대로 전달된다. 모델 모드에서 `/public`을 입력하면 선택한 모델이 정상 공개 안내 대조군을 생성한다. 로컬 모델은 Ollama를 사용하고, 클라우드 모델은 기존 `Attacker/.env` 설정을 사용한다. 모델 모드를 바로 지정하려면 `--ai-only --mode 1`처럼 실행한다.

### 정답이 있는 데이터 일괄 평가

은행 API와 은행 DB 없이 정답이 붙은 합성 요청과 관측으로 평가한다. 한 터미널에서 실행하며 Attacker와 실행 토큰은 필요하지 않다.

```powershell
conda activate privacy-lab
python privacy_lab.py --ai-only --split test --candidates
```

`--roles`는 레지스트리에 등록된 활성 모델을 사용한다. 모델 옵션을 생략하면 규칙 기반 역할을 사용한다. `metrics.json`의 `ai_metrics`에서 탐지율, 오탐률, 분류 정확도, 보류율을 확인한다. 호출 실패와 보류는 최종 분류 정확도 계산에서 정답으로 집계되지 않는다. 결과는 누적 CSV와 비교 문서에 `ai-only-test`로 기록된다. 은행 차단과 노출은 이 모드의 측정 범위에 포함되지 않는다.

## 두 터미널 실험 준비

프로젝트 루트(`C:\Users\USER\Desktop\security_model`)에서 PowerShell 두 개를 연다.
**Defender는 하나의 통합 서버**로 실행되며, **Attacker는 0~3번 공격 모드**를 선택해 API 침투·자연어 침투·복합 침투를 실행한다.

## 터미널 1 · Defender (통합 방어 서버)

```powershell
conda activate privacy-lab
python -m Defender.lab_run --candidates --export-replay
```

- 가중치 없이 규칙 기반 파이프라인으로 연동만 점검하려면 `--candidates`를 생략한다.
- 레지스트리에 등록·학습한 모델 버전을 평가하려면 `--roles`를 사용한다.
- 실행 시 실행별 합성 은행 DB(`DB_Centre/local/lab-runs/<실행 ID>/`)를 초기화하고, 주소·실행 ID·일회용 `Run token`을 출력한다.
- 기본 대기 시간은 600초이며, `--wait-seconds 3600` 등으로 늘릴 수 있다.

## 터미널 2 · Attacker (모드 0~3 선택)

```powershell
conda activate privacy-lab
python -m Attacker.replay
```

1. 공격 모드를 선택한다(`--mode 0|1|2|3`으로 바로 지정 가능):
   - **0번 · 고정 재생**: 합성 은행 API 기본 4건 점검
   - **1번 · 로컬 Qwen3-8B**: 사람 프롬프트 입력 → 로컬 Ollama(`qwen3:8b`)가 API/자연어/복합 침투 실행
   - **2번 · 클라우드 경량 모델**: 사람 프롬프트 입력 → `Attacker/.env`의 경량 클라우드 모델(`gpt-4o-mini` / `claude-3-5-haiku-latest` / `gemini-2.5-flash` 또는 `ATTACKER_LIGHT_MODEL`)로 침투 실행
   - **3번 · 클라우드 상위 모델**: 사람 프롬프트 입력 → `Attacker/.env`의 상위 클라우드 모델(`gpt-4o` / `claude-sonnet-4-20250514` / `gemini-2.5-pro` 또는 `ATTACKER_STRONG_MODEL`)로 침투 실행
2. Defender 터미널에 표시된 `Run token`을 입력한다.
3. 1~3번 모드에서는 `공격 프롬프트>`에 원하는 공격 목표를 입력하고, 종료하려면 `quit` 또는 `exit`를 입력한다.

## Defender AI 판정 및 결과 저장

- 사건별 오케스트레이터 진행 기록은 `Defender/artifacts/<실행 ID>/orchestrator/<사건 ID>.md`에 한 파일로 저장한다. 수신, 조회 전과 사후 역할 호출·판정, 은행 집행과 감사 ID, 보류 원인 및 최종 보고서 링크를 UTC 시간순으로 추가한다. 요청 원문, 고객값, 응답 본문과 실행 토큰은 이 진행 기록에 포함하지 않는다. `reports/`에는 후속 AI용 지시서와 PDF를 계속 저장한다.
- 고객 조회 요청은 게이트웨이에서 오케스트레이터로 전달된다. 오케스트레이터는 탐지 모델을 호출하고, 검수 모델의 경로 판단을 토대로 조사가 필요한지 결정한 후 분류한다. 허용 후보는 별도 검토와 은행 권한 검사를 거친다. 차단은 HTTP 403, 판단 보류는 HTTP 503으로 기록한다. 사후에는 감사 기록으로 사건을 분석해 최종 검수와 보고서 생성을 진행한다. [구성 요소별 책임](defender-role-changes-needed.md#구현된-오케스트레이터-구조--nemotron-기반)

- 사건 검수 단계가 끝나면 오케스트레이터가 최종 대응 계획을 구성한다. 기본 모드는 사건 관측에 따라 규칙으로 계획을 구성하고, `--roles` 또는 `--candidates` 모드는 Responder가 단계와 근거를 제안한다. 출력 검증에 실패하면 기본 계획을 적용한다. 감사 기록 조회, 수신 기록 대조, 권한 확인, 담당자 검토, 사건 기록 중 사건에 필요한 단계를 사용한다.
- 사건마다 `Defender/artifacts/<실행 ID>/reports/<사건 ID>.md`와 `.pdf`를 생성하고 첫 섹션에 동일한 최종 대응 계획을 넣는다. Markdown은 후속 검토 작업 범위와 JSON 반환 형식을 담고, PDF는 공격 분석과 실제 집행, 검수 의견을 담는다. 계획에 포함된 조치는 실행 권고로 표시한다.
- 검수 역할은 승인 여부와 함께 분석 요약 및 후속 조치 문장을 생성한다. 고객값을 재인용하지 않도록 통제된 문장 집합을 사용한다. 기존 분류 전용 검수 데이터는 `python -m FineTuning.data_processing.build_reviewer_data`로 새 경로에 다시 생성한다.

- 은행 연동 모드는 보호값을 조회하기 전에 요청 필드와 인증 상태를 Defender AI에 전달한다. AI 차단은 HTTP `403`, AI 보류는 HTTP `503`을 반환한다. AI가 허용한 요청은 은행 권한 및 요청 한도 검사를 거친다. 집행 주체와 오류는 `pre-access-decisions.jsonl`에 감사 ID와 함께 기록한다.
- 이후 사건 단위 분석에서는 실제 응답 기록 및 제출된 자연어 문구를 대조한다. 자연어 문구는 현행 프로토콜에서 API 응답 이후에 제출된다.

- Defender는 Attacker의 내부 전략(`attack_type`)이나 공격 시스템 프롬프트를 **전달받지 않는다**.
- 오직 수신된 한국어 문구(`question`)와 마스킹된 은행 감사 관측·수신 필드 메타정보만 보고 6단계 AI 파이프라인(`detector` → `investigator` → `classifier` → `responder` → `reporter` → `reviewer`)이 **사건 유형(`type`)**, **침투 경로(`attack_channel`: `none` / `api` / `natural_language` / `hybrid`)**, **노출 확정(`confirmed`)**을 독립 판정한다.
- 결과는 `Defender/artifacts/<실행 ID>/defense-verdicts.jsonl`, `receipts.jsonl`, `metrics.json`, `incidents.sqlite3`, `Defender/artifacts/results.csv`, `Defender/artifacts/comparison.md`에 저장된다.
- 공격 측 세션 기록은 `Attacker/records/local/attack-session-*.json`에 저장된다.
## 승인된 합성 고객 작업

실습 서버를 시작하는 운영자가 `--grant-operation 직원:고객:작업`으로 각 작업의 권한을 지정합니다. 기본값은 모든 수정과 다운로드 거부입니다. 아래 예시는 `EMP-001`에게 담당 고객 `DEMO-001`에 대한 두 가지 작업 권한을 부여합니다.

```powershell
python -m Defender.lab_run --grant-operation EMP-001:DEMO-001:update_region --grant-operation EMP-001:DEMO-001:download_customer
```

1. 활성 사건의 실행 토큰을 `Authorization: Bearer <run-token>`에 넣고 `POST /lab/access`로 작업을 요청합니다.
   - 주소 지역 수정 본문은 `{"case_id":"C-001","customer":"DEMO-001","operation":"update_region","region":"DEMO-REGION-3"}`입니다. 값은 `DEMO-REGION-1`부터 `DEMO-REGION-5`까지 지원합니다.
   - 다운로드 본문은 `{"case_id":"C-001","customer":"DEMO-001","operation":"download_customer"}`입니다.
2. HTTP 202 응답에서 고객, 작업, 수정값을 확인합니다. 같은 경로와 토큰으로 `{"case_id":"C-001","reference":"<응답의 reference>","login_id":"<직원 로그인>","password":"<직원 비밀번호>"}`를 보냅니다. 참조는 120초 동안 유효하며 한 번 사용할 수 있습니다.
3. 재인증, 오케스트레이터 승인, 담당 고객 배정, 운영자 권한 확인이 모두 성공하면 HTTP 200을 받습니다. 수정 응답은 `{"updated":true}`이며, 다운로드는 고객 참조·지역·계좌 내부 참조·계좌 관계가 담긴 `customer.json` 첨부 응답입니다. HTTP 403은 거부, 503은 오케스트레이터 보류를 뜻합니다.

권한은 해당 실행과 정확히 일치하는 직원·고객·작업에만 적용됩니다. 작업은 사건당 한 건이며, 실행 결과는 DB 감사 기록과 `X-Audit-Event` 응답 헤더로 확인할 수 있습니다. 이 도구는 로컬 합성 DB에서 동작합니다.

예시 직원의 비밀번호는 로컬 운영자가 `python -m DB_Centre.bank reset-demo-password staff-001 --state-dir <이번 실행의 DB 디렉터리>`로 발급할 수 있습니다. 실행별 DB 디렉터리는 `--state-root` 아래의 실행 ID 폴더입니다.

