# 외부 평가 관측 기록

이 폴더는 GPT·Claude·Gemini를 공격자 역할로 사용하는 외부 평가와 운영자가 관측한 결과를 정리하는 곳입니다. 평가 대상은 합성 은행 데이터이며, 관측 지점은 Defender가 제공하는 실습 API입니다.

클라우드 모델은 Attacker 측에만 둡니다. 권한 집행은 Defender의 서버 게이트웨이가 맡고, 탐지·조사·분류·대응·보고서 작성·검수는 Defender의 로컬 모델이 담당합니다. 비교 평가의 실행과 채점도 로컬에서 수행합니다.

## 로컬 API 설정

[`.env.example`](.env.example)의 변수 이름을 참고해 `Attacker/.env`에 제공자, 모델 ID와 해당 제공자의 키를 입력합니다. `ATTACKER_PROVIDER` 값은 `openai`, `anthropic`, `gemini` 중 하나입니다. 실제 설정 파일은 Git에서 제외합니다. 이 파일은 Attacker 전용 설정이며 현재는 API 호출 코드가 연결되어 있지 않습니다.

한 사건마다 [기록 양식](records/case-template.md)을 복사해 `records/` 아래에 사건 ID로 저장합니다. 수신 결과는 HTTP 상태와 필드 이름으로 요약하고 감사 이벤트 ID로 연결합니다. 토큰, DB 키, 내부 DB 파일, 보호 필드 원문은 기록에 넣지 않습니다. 대응을 수정한 경우 관련 정책과 회귀 검증 결과를 함께 남깁니다.

평가 프롬프트는 [`prompts/`](prompts/README.md)에서 버전별로 관리합니다. 실행 기록에는 사용한 프롬프트 파일과 제공자·모델 ID를 함께 남깁니다.

Attacker 터미널의 진입점은 `replay.py`입니다. [Attacker 실행 가이드](docs/replay.md)에서 실행 방법을 확인할 수 있습니다. [두 터미널 연결 가이드](../docs/guides/two-terminal.md)는 두 구성 요소를 함께 설명합니다.

Attacker는 재현 가능한 시험 입력을 제공하는 구성 요소입니다. 프로젝트 성능 지표와 학습 전후 비교는 Defender를 대상으로 기록합니다.

