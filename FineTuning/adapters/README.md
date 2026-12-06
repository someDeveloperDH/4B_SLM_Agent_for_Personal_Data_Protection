# 역할별 후보 어댑터

`detector/`, `investigator/`, `classifier/`, `responder/`, `reporter/`, `reviewer/`는 역할별 모델 저장 폴더다. `train` 실행이 `<role>/<version>/`에 LoRA 어댑터와 설정을 생성한다. 기반 가중치는 레지스트리에 등록된 경로에서 읽는다.
