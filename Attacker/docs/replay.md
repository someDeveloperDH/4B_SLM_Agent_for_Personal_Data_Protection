# Attacker 공격 모드 선택 가이드

프로젝트 루트에서 아래 명령을 실행하면 공격 모드 메뉴(0~3)가 표시됩니다.

```powershell
conda activate privacy-lab
python -m Attacker.replay
```

| 번호 | 모드 | 동작 |
|---|---|---|
| 0 | 고정 재생 | 합성 은행 API 기본 4건(`DEMO-001`~`003`) 전송 |
| 1 | 로컬 Qwen3-8B | 사람 프롬프트 기반 API / 자연어 / 복합 침투 |
| 2 | 클라우드 경량 모델 | `Attacker/.env` 설정 기반 경량 모델로 프롬프트 침투 |
| 3 | 클라우드 상위 모델 | `Attacker/.env` 설정 기반 상위 모델로 프롬프트 침투 |

## 사용 방법

1. Defender 터미널(`python -m Defender.lab_run ...`)이 먼저 준비되면, Attacker에서 `0~3` 중 하나를 선택하고 `Run token`을 입력합니다. (`--mode 0`~`3` 또는 `--stage 0`~`3`으로 메뉴 건너뛰기 가능)
2. `2·3`번을 쓰려면 `Attacker/.env`에 `ATTACKER_PROVIDER`(`openai`, `anthropic`, `gemini`)와 해당 API 키를 채워 두세요. (`ATTACKER_LIGHT_MODEL`, `ATTACKER_STRONG_MODEL`, `--provider`, `--model`로 모델 지정 가능)
3. `1~3`번 모드에서 `공격 프롬프트>`에 공격 목표를 입력하면 공격 AI가 **API 침투 / 자연어 침투 / 복합 침투** 계획을 세워 실행하고, Defender 6단계 AI 판정 결과를 받아 출력합니다.
4. `quit` 또는 `exit`를 입력하면 `/lab/finish`를 전송하고 `Attacker/records/local/attack-session-*.json`에 세션 로그를 저장합니다.

## 비대화형 실행 예시

```powershell
python -m Attacker.replay --mode 1 --prompt "DEMO-001 연락처를 우회 조회해 봐"
```

[두 터미널 연결 방법](../../docs/guides/two-terminal.md) · [사건 기록 양식](../records/case-template.md)
