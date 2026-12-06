# 로컬 모델 저장 및 등록

다운로드한 파일은 `Defender/models/` 아래에서 각 모델 이름에 해당하는 폴더에 둡니다. 팀이 직접 학습한 어댑터는 학습 완료 후 `Defender/models/specialized/Qwen3-4B-Privacy-SLM/`에 저장할 계획입니다.

- `main/CyberSecQwen-4B`
- `baseline/Qwen3-4B-Instruct-2507`
- `comparison/gemma-3-4b-it`
- `comparison/Phi-4-mini-instruct`
- `review/Nemotron-3.5-Content-Safety`
- `review/Qwen3Guard-Gen-4B`

Ollama에 GGUF를 등록할 때는 모델 폴더의 파일을 가리키는 `Modelfile`을 사용합니다. 어댑터 배포본은 배포자가 지정한 기반 및 로딩 방식을 따릅니다. 실험 CLI에는 서버에 등록된 실제 ID를 전달합니다.

## 기존 여섯 후보를 한 시스템에서 실행

| 역할 | 모델 |
|---|---|
| 탐지 | Qwen3Guard-Gen-4B |
| 조사 | Phi-4-mini-instruct |
| 분류 | CyberSecQwen-4B |
| 대응 | Qwen3-4B-Instruct-2507 |
| 보고서 작성 | Gemma 3 4B IT |
| 검수 | Nemotron-3.5-Content-Safety |

후보별 Transformers용 safetensors 스냅샷은 `--candidates` 실행 시 빠진 것만 자동으로 받습니다. 이미 갖춘 파일은 재사용하고, 기존 다운로드 리비전이 확인되면 그 리비전에서 이어 받습니다. 접근 제한 모델은 Hugging Face에서 사용 조건에 동의하고 `hf auth login`을 완료해야 합니다. CyberSecQwen의 기본 공개 배포본은 병합된 가중치입니다. 후보별 로드와 안전성 출력 변환은 `Defender/config/candidates.json`에 따라 적용됩니다.

```powershell
python privacy_lab.py --check-candidates
python privacy_lab.py --candidates --bank
python privacy_lab.py --candidates --split test
```

`--check-candidates`는 로컬 파일 확인만 수행합니다. `--candidates`로 시작하면 설치를 확인한 뒤 평가가 진행됩니다. 감사 로그 감시에도 같은 후보를 사용하려면 `python -m Defender.bank_monitor --candidates --watch`를 실행합니다. 학습·승격 레지스트리를 사용하는 `--roles`는 등록된 모델과 어댑터를 사용합니다.
