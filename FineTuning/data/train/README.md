# 학습 데이터

역할마다 `<role>-1k.jsonl`, `<role>-5k.jsonl`, `<role>-10k.jsonl` 중 필요한 파일을 만든다. 각 행에 `example_id`, `family_id`, `split`, `role`, `reviewed_by`, `input`, `chosen`을 기록한다. 여기서는 `split`이 `train`이다. 분할마다 최소 네 사건군과 정상·보호 사례가 모두 필요하다.

검토자가 확인한 합성 관측만 사용한다. 실제 고객값, 인증 토큰, 공격자 내부 전략은 입력에 넣지 않는다. `classifier`와 `reporter`는 `input.classify_attack_channel: true`와 `chosen.attack_channel`을 사용한다.
