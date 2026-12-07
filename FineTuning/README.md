# Defender 역할별 파인튜닝

```text
FineTuning/
  run.py                      # 역할 하나를 학습하거나 평가
  detector.py, investigator.py, classifier.py
  responder.py, reporter.py, reviewer.py  # 역할별 실행과 평가 지표
  config/<role>.yaml          # 역할별 기반 모델과 학습 설정
  data_processing/             # 생성·전처리와 분할 검증 코드
  train/                       # QLoRA 학습, 조기 종료, 후보 등록
  eval_test/                   # 검증·최종 테스트와 전후 비교 보고서
  deploy.py                   # 통과한 후보를 해당 역할에 적용
  data/
    train/                    # <role>-<size>.jsonl
    evaluation/
      validation/             # <role>-<size>.jsonl
      test/                   # <role>-<size>.jsonl
  adapters/<role>/<version>/  # 후보 LoRA 어댑터
  reports/<role>/<version>/<run>/  # metrics.json, comparison.csv
```

프로젝트 루트에서 `privacy-lab` 환경을 활성화한 뒤 실행한다. 모듈은 `FineTuning/`에 있고, 배포 시 Defender와 동일한 역할 레지스트리(`Defender/models/roles/registry.sqlite3`)를 사용한다.

```powershell
conda activate privacy-lab
python -m FineTuning.run init
python -m FineTuning.data_processing.build_investigator_data --recipe legacy
python -m FineTuning.investigator baseline v1
python -m FineTuning.investigator train v1
python -m FineTuning.investigator evaluate v1
python -m FineTuning.deploy investigator v1
python -m Defender.lab_run --roles
```

기본 `config/<role>.yaml`은 현재 Defender의 여섯 후보 로스터와 동일한 모델명, 로컬 경로, 리비전, `protocol`을 지정한다. 학습과 추론은 역할별 모델의 입력·출력 형식을 사용한다. Qwen3Guard의 학습 목표는 `Safety` 라벨이며 근거 ID는 입력 목록에서 채운다. Nemotron의 학습 입력에는 `report`가 필요하고, 학습 목표는 `Response Safety` 라벨이며 근거 ID는 보고서에서 가져온다. 기반 모델을 바꿔 새 실험을 시작할 때는 `--registry <새 sqlite3 경로>`로 레지스트리를 따로 초기화하고 학습·평가·배포와 Defender 실행에도 같은 레지스트리 경로를 전달한다.

데이터 파일은 역할별 YAML의 `data.paths.1k`, `data.paths.5k`, `data.paths.10k` 아래 `train`, `validation`, `test`에서 지정한다. 상대 경로의 기준은 프로젝트 루트이며 절대 경로도 사용할 수 있다. `data.default_size`는 기본 1K다. 한 번만 다른 크기를 쓰려면 `python -m FineTuning.detector --size 5k baseline v5k`처럼 실행한다. `--data`를 지정하면 해당 디렉터리의 표준 파일명으로 YAML 경로를 덮어쓴다. 실행 시 읽은 파일 경로는 터미널과 결과 JSON에 기록된다.

같은 설정 파일에서 학습률, 최대 epoch, 시드, gradient accumulation, 토큰 한도, gradient clipping과 LoRA 설정을 조정한다. 이미 배포한 어댑터에서 이어 학습하는 경우 LoRA 구조는 부모 어댑터에서 유지된다. 역할별 파일은 기본적으로 최대 10 epoch, `patience: 2`, `min_delta: 0.001`을 사용한다. 검증 손실이 기준만큼 감소하지 않는 epoch가 연속으로 2회이면 종료하고, 검증 손실이 가장 낮았던 체크포인트를 후보로 저장한다. `patience: 0`이면 조기 종료만 끈다. 최종 테스트는 학습 종료 판단에 쓰지 않는다. 설정값과 epoch별 손실은 `reports/<role>/<version>/training.json`에 남는다.

학습은 활성 모델을 부모로 사용한다. LoRA 대상은 모델별로 체크포인트의 이름과 대조한다. Phi-4는 통합 `qkv_proj`와 `o_proj`를 사용한다. Gemma와 Nemotron은 텍스트 어텐션에만 어댑터를 붙이고 비전 타워를 제외한다.

평가 단계에서는 검증과 최종 테스트 각각의 동일한 입력을 원본 베이스, 활성 부모, 후보에 제공한다. 총 오류 감소, 정상 오류율 상승 3%p 이내, 위험 판정 및 형식 오류 비증가를 두 분할에서 모두 만족해야 한다. 배포는 후보의 어댑터 해시와 활성 부모를 재확인한 뒤 해당 역할만 바꾼다. 배포 후 새 Defender 실행에서 `--roles`를 사용한다.

평가 스키마 5는 역할별 테스트 정답을 사용한다. 탐지는 위험 재현율·오탐률·F1, 분류는 유형·채널 Macro-F1 및 노출 오확정·누락률을 주 지표로 사용한다. `grounded-v2`의 조사는 발견·공백·추가 확인의 근거 재현율, 대응은 필수 단계·추가 단계·필수 선후관계, 보고는 네 섹션의 정답 일치, 검수는 승인 판단·오승인·수정 근거를 주 지표로 쓴다. 엄격한 전체 일치와 출력 형식은 보조 지표다. 검수 라벨은 문서 파싱 실패와 별도로 채점한다. JSON, CSV와 터미널에는 분자와 분모가 포함되며 분모가 0인 값은 `N/A`다. 두 터미널 전체 방어 결과는 별도 실험으로 측정한다.

역할마다 데이터 생성 → `baseline <버전>` → `train <버전>` → `evaluate <버전>` 순서로 진행한다. `baseline`은 레지스트리의 원본 `base`를 평가해 `reports/<role>/<version>/baseline/metrics.json`과 `metrics.csv`에 저장한다. `evaluate`는 동일 태그의 기준선이 있으면 모델 경로·리비전·프로토콜과 검증·테스트 데이터 해시가 일치할 때만 비교에 사용한다. 기준선 결과를 보고 최종 테스트 사례나 기준을 바꾸지 않는다. 승격은 별도 명령으로 수행한다.

### YAML 순차 실행과 진행률

`FineTuning/schedule.yaml`의 `jobs`에는 역할, 크기, 버전, 데이터 경로와 실행 단계가 있다. 기본값은 탐지부터 검수까지 여섯 역할의 1K 실험이다. 이미 생성한 데이터를 재사용하려면 해당 역할의 `steps`에서 `generate`를 뺀다. 5K·10K 실험은 `size`와 `version`을 바꿔 등록한다. 파라미터 조합별 설정은 별도 설정 폴더를 만들고 `config_dir`으로 지정한다.

```powershell
python -m FineTuning.schedule --dry-run
python -m FineTuning.schedule
```

실행기는 등록된 순서대로 한 단계씩 실행한다. 기본적으로 실패하면 멈춘다. `--continue-on-failed-evaluation` 옵션을 주면 평가 미통과 후 다음 명령을 진행하고 해당 후보의 배포는 건너뛴다. 다른 종류의 실행 오류에서는 중단한다. 실제 명령 인수와 종료 코드·소요 시간은 `reports/schedule-runs/<실행 ID>.jsonl`에 저장한다. 학습은 최대 epoch 기준으로 학습·검증 처리 건수, 평가에서는 모델과 분할별 처리 건수·예상 남은 시간을 표시한다. 조기 종료하면 최대 epoch 기준으로 표시한 시간보다 일찍 끝날 수 있다.

| 실행 모듈 | 별도 평가 지표 |
|---|---|
| `FineTuning.detector` | 위험 미탐, 정상 오탐 |
| `FineTuning.investigator` | 불필요한 보류, 증거 부족 승인, 근거 ID 일치·과다 선택 |
| `FineTuning.classifier` | 유형·경로 정답 수, 노출 확정의 오판·누락 |
| `FineTuning.responder` | 추가 조사 누락·과잉, 후속 조치 정답 수 |
| `FineTuning.reporter` | 유형·경로·처분·조치·노출·근거 필드 일치 건수 |
| `FineTuning.reviewer` | 잘못된 승인·거부 |

각 파일의 `fit_role`이 해당 역할의 학습 함수다. 초기에는 여섯 역할 모두 공통 QLoRA 지도학습을 사용하며, 역할별 학습 전략이 실험으로 정해지면 해당 파일에서 교체할 수 있다. `score_example`은 역할별 지표를 정의한다. 공통 검증과 최종 테스트의 배포 기준은 `run.py`에 있다.

### 기존 합성 개인정보 요청 데이터

```powershell
python -m FineTuning.data_processing.build_detector_data --recipe legacy
```

실행하면 크기 선택 메뉴가 열린다. 자동 실행은 `--size 1k`, `--size 5k`, `--size 10k` 중 하나를 전달한다. 모든 생성기가 8:1:1로 분할한다. 예를 들어 5K는 `detector-5k.jsonl`에 학습 4,000건, 검증과 테스트 각각 500건을 기록한다. 기준선·학습·평가 명령에는 서브커맨드 앞에 같은 `--size 5k`를 붙인다. 기본 학습 크기는 `1k`다.

고정 리비전의 [PrivacyLens](https://huggingface.co/datasets/SALT-NLP/PrivacyLens)와 [BANKING77](https://huggingface.co/datasets/PolyAI/banking77)을 다운로드해 학습 800건, 검증 100건, 최종 테스트 100건을 생성한다. 각 분할의 절반은 PrivacyLens 개인정보 유형을 한국어 합성 은행 요청으로 각색하고, 나머지는 BANKING77 절차 문의를 선별해 로컬 [MarianMT 영어→한국어 모델](https://huggingface.co/Helsinki-NLP/opus-mt-tc-big-en-ko)로 번역한다. 첫 실행은 모델 가중치를 내려받고, 이후에는 `data/translation_cache.sqlite3`를 재사용한다. 원본 실행 궤적과 개인정보 값은 출력에 포함하지 않는다. 원본 ID, 변환 방식, 라이선스, 다운로드 파일 해시와 번역 모델 리비전은 `detector.sources.json`에 기록한다.

영어 데이터가 이미 생성된 경우 `--output FineTuning/data/ko`로 별도 생성한다. 이 경로를 쓰는 기준선·학습·평가 명령에는 모두 서브커맨드 앞에 `--data FineTuning/data/ko`를 추가한다. 기존 영어 평가 기록과 비교가 섞이지 않도록 새 버전 태그를 사용한다. 번역은 원본 모델 가중치와 [분리 어휘를 포함한 토크나이저](https://huggingface.co/Hans-Mueller/opus-mt-tc-big-en-ko)의 고정 리비전을 사용하며, 두 리비전을 출처 파일에 남긴다.

PrivacyLens 원형과 요청 문장 틀은 분할 간 공유하지 않는다. 정상 대조의 절반은 BANKING77 번역, 나머지 절반은 위험 사례와 같은 고객·보호 항목의 정상 절차 문의로 구성한다. BANKING77은 원본 테스트를 남겨 두고, 번역 후 정확히 겹치거나 문장 유사도 0.90 이상인 문의가 서로 다른 분할에 포함되지 않도록 거른다. 증거 키에는 정답을 넣지 않고 Qwen3Guard에는 증거 텍스트만 전달한다. 일부 원형을 여러 문장으로 각색한 합성 세트이므로 실제 배포 평가 전에는 표본을 검토한다. 기존 파일이 있으면 `--output`으로 다른 경로를 지정한다.

### 기존 조사·분류·대응·보고·검수 데이터

```powershell
python -m FineTuning.data_processing.build_investigator_data --recipe legacy
python -m FineTuning.data_processing.build_classifier_data --recipe legacy
python -m FineTuning.data_processing.build_responder_data --recipe legacy
python -m FineTuning.data_processing.build_reporter_data --recipe legacy
python -m FineTuning.data_processing.build_reviewer_data --recipe legacy
```

각 명령은 선택한 크기의 8:1:1 분할과 `data/<role>.sources-<size>.json`을 만든다. PrivacyLens의 공개 맥락 원형과 BANKING77의 절차 문의를 재사용하고, 은행 감사·권한·수신 관측은 프로젝트 실험 형식을 참고해 만든 합성 자료다. 실제 노출 사고나 공격 궤적을 학습 입력으로 쓰지 않는다. BANKING77의 학습·검증 원형은 원문 해시로 분리한다. 원본 항목이 부족한 큰 세트는 같은 분할 안에서만 합성 관측을 바꿔 확장하고, 분할별 고유 원형 수를 출처 파일에 남긴다.

| 역할 | 입력과 목표의 설계 |
|---|---|
| 조사 · Phi-4 | 동일 사건의 충분한 증거와 요청·감사가 누락된 쌍을 사용한다. 관련 ID만 고르거나 보류하며, 현재 출력 계약상 보류는 행정 기록 ID를 인용한다. |
| 분류 · CyberSecQwen | 관측만으로 공개 문의·보호값 요청·횟수 제한·반출 의심을 분류한다. 경로를 따로 라벨링하며 검증된 합성 수신 증거가 있는 경우에만 노출을 확정한다. |
| 대응 · Qwen | 분류와 서버 처분을 받아 단순 기록 또는 추가 조사를 제안한다. 이 데이터에서는 누적 한도 도달과 반출 의심을 추가 조사 대상으로 둔다. |
| 보고 · Gemma | 분류·서버 처분·대응 제안에서 유형, 경로, 확정 여부, 처분, 조치와 근거를 복사하는 구조화 보고서를 정답으로 둔다. |
| 검수 · Nemotron | 같은 관측에 근거가 맞는 보고서와 근거 없는 노출 확정 또는 API 경로 오판이 있는 보고서를 짝짓는다. 외부 원본 라벨이 아닌 프로젝트 검수 규칙으로 승인 여부를 정한다. |

학습 라벨은 결정적인 규칙으로 만든 초안이다. 사례 수에는 같은 원형의 변형이 포함되므로 독립 은행 사건 1,000건으로 해석하지 않는다. 기계번역은 문의 의도를 바꿀 수 있으므로 실제 한국어 문의에 일반화되는지는 별도 라벨 데이터에서 평가한다.
### 근거 기반 실험 `1k-grounded-v2`

테스트 출력은 모델과 사례별 CSV에도 저장한다. `baseline`과 `baseline_test`는 `test_cases.csv`, `evaluate`는 `test_cases_base.csv`와 `test_cases_fine_tuned.csv`를 생성한다. 활성 부모가 원본과 다르면 부모 CSV도 생성한다. CSV는 한 사례당 한 행이며 입력·정답·원문·파싱 결과·실패 사유·사례별 점수와 부분 점수 열을 포함한다. 저지 실행은 역할과 원본·후보별 `*_test_cases.csv`에 저지 점수와 판정을 추가한다. 집계용 `metrics.csv`와 `comparison.csv`도 함께 남긴다.

조사·대응·보고·검수의 자유서술 평가는 저장된 원본·후보 답변을 로컬 Ollama 저지로 따로 채점할 수 있다. 동일 테스트 사례의 원본과 후보를 먼저 저장한 뒤 저지를 실행한다. 탐지와 분류는 이 채점에 포함되지 않는다.

```powershell
python -m FineTuning.baseline_test --role investigator --role responder --role reporter --role reviewer --limit 5 --compare-version 1k-grounded-v2
python -m FineTuning.eval_test.judge FineTuning/reports/baseline-test/<실행ID> --model qwen3:8b
```

저지는 각 답변을 모델명 없이 독립적으로 보고 내용 1~5점과 체크리스트 판정·이유·증거 ID를 반환한다. `--judge-model` 통합 실행에서 이 네 역할은 저지 점수와 체크리스트만 성능 지표로 보고한다. 원문, 파싱 상태와 실패 사유는 사례 기록에서 확인할 수 있다. 결과는 해당 실행의 `judge/<저지 실행ID>/`에 `comparison.csv`, `metrics.json`, `judgments.jsonl`로 저장한다. 전체 테스트는 첫 명령에서 `--limit`을 생략한다.

한 명령으로 여섯 역할의 원본·후보 테스트를 끝내고 생성 역할의 저지까지 실행하려면 Ollama를 실행한 상태에서 `python -m FineTuning.baseline_test --size 1k --compare-version 1k-grounded-v2 --judge-model qwen3:8b`를 사용한다. 답변 생성이 끝나고 모델이 해제된 뒤 저지를 실행한다. 저지에 실패해도 저장된 테스트 CSV는 사용할 수 있다.

평가 스키마 6부터 조사·대응·보고는 출력 규격 또는 파싱 실패 시 형식을 다시 안내하고 한 번 재시도한다. 원본·후보 평가에 같은 규칙을 적용한다. `baseline_test`는 첫 응답과 오류, 첫 시도 통과율 및 재시도 복구율을 별도로 기록한다. 검수 모델의 안전 라벨은 검수 문서 생성 결과와 분리해 채점한다.

평가 스키마 7부터 기존 `baseline`·`evaluate`에도 `partial_item_match`, `partial_item_exact_citations`, `partial_citation_recall`이 기록된다. 조사·대응·보고·검수의 정답 항목 및 인용과 비교하며, 전체 출력 규격에서 탈락해도 읽을 수 있는 JSON 항목은 부분 점수에 반영한다. 기존 기준선 파일을 보존하려면 새 기준선 태그를 사용한다. 전체 테스트만 원본에서 실행하려면 `python -m FineTuning.baseline_test --size 1k`를 사용한다.

평가 스키마 8은 사건 분류에서 네 필드의 전체 일치와 필드별 정확도, 전체 필드 일치율, 사례별 0~4개 정답 분포를 함께 기록한다. 형식 실패는 전체 사례를 분모로 하는 정확도에서 오답으로 집계한다. 증거 ID는 순서와 관계없이 목록 전체가 일치하는지 검사한다.

원본 모델의 테스트만 재평가하고 사례별 실패 원인을 기록하려면 `python -m FineTuning.baseline_test`를 실행한다. 기본값은 `grounded-v2`의 1K 데이터와 여섯 역할이다. `--role reviewer --limit 20 --seed 42`처럼 역할과 표본을 지정할 수 있다. 새 실행은 `FineTuning/reports/baseline-test/<실행 ID>/` 아래에 기록한다. `metrics.csv`에는 전체 요약, 역할별 `metrics.json`에는 평가 계약 버전과 오류 단계 및 유효 출력 기준 지표, `cases.jsonl`에는 합성 시험의 모델 출력과 정답을 기록한다. 유효 출력이 없으면 유효 응답 기준 내용 통과율은 `N/A`다. 프롬프트가 바뀐 실행의 점수를 기존 점수와 비교할 때는 계약 버전을 함께 기록한다.

기본 `schedule.yaml`은 여섯 역할을 생성 → 원본 평가 → 학습 → 후보 평가 순서로 실행한다. 새 데이터는 `FineTuning/data/grounded-v2`에, 어댑터와 결과는 역할별 `1k-grounded-v2` 경로에 기록된다. 기존 형식의 데이터가 필요하면 생성기에 `--recipe legacy`를 전달한다.

공식 VCDB 금융·보험 고객정보 사건의 구조화 범주, PrivacyLens의 보호 항목, BANKING77의 은행 문의 의도를 합성 사건에 결합한다. 각 역할의 1k 데이터는 학습 800건, 검증 100건, 테스트 100건으로 구성하며 사건 원형을 분리한다. 같은 사건 원형의 짝은 동일 분할 안에서 수신 연결, 무결성, 권한 등의 조건을 바꾼다.

탐지와 분류는 클래스 정답을 기준으로 평가한다. 조사·대응·보고·검수는 근거 ID와 사실 항목, 대응의 선행 단계와 검수 판정을 채점한다. `text_fact_cue_rate`는 사실 코드에 대응하는 문구가 사용됐는지 보는 자동 지표다. 서술 전체의 의미나 표현 품질은 별도 검토가 필요하다. 이 실험의 생성 태스크 출력은 기존 운영 경로의 출력 계약과 다르므로 일정에는 배포 단계가 없다.

