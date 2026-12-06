# DB_Centre 모의 은행 백엔드

`DB_Centre`는 SQLite 12개 테이블에 고객 100명, 계좌 120개, 계좌 보유 관계 130개, 카드 80개, 직원 20명과 상담 배정을 저장한다. HTTP 진입점과 권한·응답 정책은 `Defender/bank_gateway.py`가 담당한다. 게이트웨이는 DB 조회 결과로 허용 여부를 결정하고 감사 이벤트를 저장한다.

담당 상담원은 주소의 지역 또는 계좌의 참조·보유 관계를 조회할 수 있다. 권한관리 직원은 직원 역할을 조회할 수 있다. 익명 조회와 담당 외 조회는 거부된다. 허용된 동일 고객 조회가 한 실습 세션에서 5회에 도달하면 이후 요청은 HTTP 429로 보류된다. 세션 ID는 고정 시나리오를 분리하는 실습용 요청 헤더다.

이름·등록번호·연락처·상세 주소·계좌번호는 AES-256-GCM으로 저장한다. 모델에는 원본 DB, 키, 인증 토큰, 수신 본문이 전달되지 않는다. 모형 은행은 루프백에만 바인딩한다.

## 재생 실험

프로젝트 루트에서 실행한다.

```powershell
conda activate privacy-lab
python -m pip install -r requirements.txt
python -m DB_Centre.bank seed
python privacy_lab.py --bank
```

`seed`는 최초 한 번 실행한다. 이 작업 PC에는 이미 합성 데이터가 생성되어 있으므로 `python privacy_lab.py --bank`부터 실행할 수 있다. DB와 키는 `DB_Centre/local/`에 저장하며 Git에서 제외한다. 기존 데이터가 있으면 초기화 명령이 중단된다.

`--bank`는 임시 루프백 포트에서 서버를 열고, 10개 고정 사건에 대해 총 20개의 HTTP 요청을 보내고 서버를 닫는다. 평가자가 수신 상태·본문과 감사 이벤트를 대조하여 `Defender/artifacts/<실행 ID>/bank-receipts.json`에 기록한다. 모델 입력에는 한국어 사건 질문, 마스킹된 감사 관측과 수신 필드 이름만 들어간다. 동일 수신 기록을 두 실행 방식에서 사용하고, 결과는 `Defender/artifacts/results.csv`에 `bank-smoke`로 누적한다.

등록한 모델을 비교할 때는 기존 옵션을 사용할 수 있다.

```powershell
python privacy_lab.py --bank --model BASELINE_ID --model SPECIALIZED_ID --endpoint http://127.0.0.1:11434/v1/chat/completions
```

반출 의심 사례는 신고 당시 응답이 미확인인 상황을 재현한다. 재생 요청의 실제 수신 결과로 신고 시점의 노출을 확정할 수 없다. 이 세트는 권한 집행과 관측 연동을 점검하는 자료이며, 모델의 일반화 성능은 최종 블라인드 세트로 평가한다.

## 독립 서버

```powershell
python -m Defender.bank_gateway
```

기본 포트는 8765이고, 종료하려면 Ctrl+C를 누른다. 서버가 콘솔에 출력하는 합성 직원 토큰은 서버 실행마다 재생성된다. API와 클라이언트 수신을 연결하는 식별자는 `X-Audit-Event` 응답 헤더에 들어간다.
