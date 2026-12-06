# 역할별 모델 학습과 교체

`Defender`는 탐지, 조사, 분류, 대응, 보고서 작성, 검수의 여섯 역할을 한 파이프라인으로 연결한다. 각 역할에는 독립 인스턴스와 별도 입력·출력 계약이 있고 사건당 최대 한 번 호출한다. 조사가 불가능하거나 보고서가 앞선 판단과 불일치하거나 검수가 거절하면 내부 분석을 보류한다. 은행 권한 정책과 실제 HTTP 반환은 서버가 집행하며, 모델에는 마스킹된 사건과 서버 판정만 전달한다.

공통 기반 모델을 써도 역할마다 별도의 버전, 어댑터, 모델 객체가 있다. 레지스트리는 `Defender/models/roles/registry.sqlite3`에, 어댑터는 `Defender/models/roles/<role>/<version>/`에 저장한다. GPU에는 기본적으로 현재 역할 모델만 유지하며 모델 간에는 상태를 공유하지 않는다. `--resident-roles`로 상주 개수를 지정할 수 있다. 실제 4B 모델의 로딩 비용, 최대 메모리와 학습 동시 실행 가능 여부는 실측한다.

## 설치와 초기화

프로젝트 루트의 `privacy-lab` 환경을 사용한다. RTX 5070 Ti의 Windows 환경에서 사용한 패키지 설치 명령은 아래와 같다.

```powershell
conda activate privacy-lab
python -m pip install torch==2.8.0 --index-url https://download.pytorch.org/whl/cu128
python -m pip install -r Defender/config/requirements-training.txt
python -m pip check
```

이 PC에서 설치한 전체 Python 패키지 버전은 [Windows 학습 환경 잠금 목록](../../Defender/config/requirements-training-win64.lock.txt)에 기록했다.

Qwen 원본을 Transformers용 로컬 safetensors 스냅샷으로 내려받아 기반 모델 폴더에 둔다. 레지스트리 초기화에 해당 파일의 실제 모델 리비전을 기록하며, 그 폴더는 학습·검증 중 고정해 사용한다.

```powershell
python -m Defender.lifecycle init --base Defender/models/baseline/Qwen3-4B-Instruct-2507 --revision ACTUAL_MODEL_REVISION
python -m Defender.lifecycle status
python privacy_lab.py --roles --bank
```

`init` 후 여섯 역할의 활성 버전은 각각 원본이다. 역할별로 서로 다른 기반을 쓰려면 `--role-bases`로 `{"reviewer":{"path":"로컬 스냅샷","revision":"실제 리비전"}}`처럼 지정한다. 기존 두 역할 레지스트리는 `python -m Defender.lifecycle extend`로 확장한다. 실제로 학습한 역할에만 별도 어댑터가 붙는다. `--roles`는 내부 고정 사건 API에서도 사용할 수 있다.

## 리플레이 데이터와 학습

[합성 파일럿 예시](../../Defender/data/replay/pilot.jsonl)는 여섯 역할의 학습·검증 예시를 포함한다. 정식 평가는 별도 검토 자료와 블라인드 시험 세트를 사용한다. 외부 관측은 마스킹·검토한 후 `example_id`, `family_id`, `split`, `role`, `reviewed_by`, `input`, `chosen`으로 기록한다. 선택 필드 `rejected`는 추후 선호 학습용 교정 전 답변을 보존한다. SFT에는 `chosen`의 응답 토큰만 사용한다. 같은 사건 원형이 여러 분할에 걸치면 가져오기를 중단한다.

```powershell
$replay = 'Defender/data/replay/pilot.jsonl'
python -m Defender.lifecycle replay T02 --data $replay
python -m Defender.lifecycle train classifier v1 --data $replay
python -m Defender.lifecycle validate classifier v1 --data $replay
python -m Defender.lifecycle promote classifier v1
python -m Defender.lifecycle rollback classifier
```

`replay`는 같은 사건에서 분류 출력만 교정한 경우, 검수 출력만 교정한 경우, 둘을 교정한 경우를 비교하고 `Defender/artifacts/replay/`에 기록한다. 이 비교는 오류 분석을 돕는다. 학습 자료로 승격할 판단은 운영자가 검토한다.

QLoRA 학습은 활성 부모에서 후보를 만든다. 검증은 동일한 검증 세트에서 부모와 후보를 비교하고, 은행 권한 재생과 보호 표식 검사를 점검한다. 총 오류가 줄어야 하고, 정상 사례 오류율 상승은 3%p 이내이며, 근거 없는 확정·잘못된 승인과 형식 오류는 늘지 않아야 한다. 검증에 실패하면 종료 코드 2를 반환한다. 고정된 소형 파일럿에서 정상 표본이 적으면 정상 사례 추가 오류 한 건도 승격 기준을 넘을 수 있다.

`promote`는 통과한 검증, 현재 활성 부모, 후보 어댑터 해시를 확인하고 해당 역할만 갱신한다. 실행 중인 사건은 시작 시 선택한 버전을 사용한다. `rollback`은 직전 버전을 복구한다. 버전 변경은 SQLite에 기록된다. DPO와 추가 역할은 이후 실험이다.

## 회귀 검증

```powershell
python -m unittest discover -s Defender/tests -v
python privacy_lab.py --split test
python privacy_lab.py --bank
python privacy_lab.py --offline-roles --split test
python privacy_lab.py --offline-roles --bank
```

`--offline-roles`는 여섯 역할의 규칙 기반 기준선이다. 상세 지표에는 탐지 누락·오탐, 역할별 호출과 유효 출력 건수, 보류 원인이 들어간다. 은행 게이트웨이와 함께 `python -m Defender.bank_monitor --watch`를 실행하면 새 감사 사건이 같은 파이프라인에서 분석된다. 감시 결과는 `Defender/artifacts/monitor/bank-audit.jsonl`에 누적된다. 감사 로그의 반환 예정 필드만 관측한 경우는 노출을 확정하지 않는다.
