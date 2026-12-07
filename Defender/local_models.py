"""Independent optional CUDA model instances shared by fitting and evaluation."""

import gc
import json
from pathlib import Path
from time import perf_counter

from .registry import verify_artifact
from .lora_targets import check_targets, prepare_lora
from .model_protocols import conversation, nemotron_options, parse_response


def cuda_stack():
    try:
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    except ImportError as exc:
        raise RuntimeError("Install the optional CUDA role environment before loading models.") from exc
    if not torch.cuda.is_available() or not torch.cuda.is_bf16_supported():
        raise RuntimeError("Role models require CUDA and BF16. Check the installed PyTorch wheel.")
    return torch, AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig


def load_model(spec, *, training=False, lora=None):
    verify_artifact(spec)
    if training and not spec["adapter_path"]:
        lora, target_counts = prepare_lora(spec, lora)
        print("[LoRA 대상] " + " · ".join(f"{key} {count}개" for key, count in target_counts.items()), flush=True)
    torch, auto_model, auto_tokenizer, config = cuda_stack()
    from peft import LoraConfig, PeftModel, get_peft_model, prepare_model_for_kbit_training

    source = spec["base_path"]
    protocol = spec.get("protocol", "json")
    tokenizer_options = {}
    if protocol in ("gemma_json", "nemotron_guard"):
        from transformers import AutoProcessor, Gemma3ForConditionalGeneration

        auto_tokenizer, auto_model = AutoProcessor, Gemma3ForConditionalGeneration
    else:
        config_path = Path(source) / "tokenizer_config.json"
        if config_path.is_file():
            tokenizer_config = json.loads(config_path.read_text(encoding="utf-8"))
            extra = tokenizer_config.get("extra_special_tokens")
            if isinstance(extra, list):
                existing = tokenizer_config.get("additional_special_tokens") or []
                tokenizer_options = {"extra_special_tokens": {},
                                     "additional_special_tokens": list(dict.fromkeys([*existing, *extra]))}
    tokenizer = auto_tokenizer.from_pretrained(source, local_files_only=True, trust_remote_code=False,
                                               **tokenizer_options)
    model = auto_model.from_pretrained(
        source, local_files_only=True, trust_remote_code=False, use_safetensors=True, device_map={"": 0},
        quantization_config=config(
            load_in_4bit=True, bnb_4bit_quant_type="nf4", bnb_4bit_use_double_quant=True,
            bnb_4bit_compute_dtype=torch.bfloat16,
        ),
        dtype=torch.bfloat16, attn_implementation="sdpa",
    )
    if training:
        model = prepare_model_for_kbit_training(model, gradient_checkpointing_kwargs={"use_reentrant": False})
        model.config.use_cache = False
    if spec["adapter_path"]:
        model = PeftModel.from_pretrained(model, spec["adapter_path"], is_trainable=training, local_files_only=True)
    elif training:
        check_targets((name for name, _ in model.named_modules()), lora, spec["role"])
        model = get_peft_model(model, LoraConfig(**lora, task_type="CAUSAL_LM"))
    if training:
        model.train()
    else:
        model.eval()
    return model, tokenizer


class RoleModels:
    """Keep distinct model objects and never switch an adapter on a shared object."""

    def __init__(self, max_loaded=1, *, on_completion=None):
        self.max_loaded = max_loaded
        self.loaded = {}
        self.on_completion = on_completion

    def close(self):
        if self.loaded:
            self.loaded.clear()
            gc.collect()
            cuda_stack()[0].cuda.empty_cache()

    def __call__(self, role, spec, payload):
        if spec["role"] != role:
            raise ValueError("Role model mismatch.")
        torch = cuda_stack()[0]
        identity = (spec["version"], spec["base_path"], spec["artifact_sha256"])
        cached = self.loaded.get(role)
        if cached and cached[0] != identity:
            del self.loaded[role], cached
            gc.collect()
            torch.cuda.empty_cache()
        if role not in self.loaded:
            if len(self.loaded) >= self.max_loaded:
                del self.loaded[next(iter(self.loaded))]
                gc.collect()
                torch.cuda.empty_cache()
            self.loaded[role] = (identity, *load_model(spec))
        _, model, tokenizer = self.loaded[role]
        protocol = spec.get("protocol", "json")
        chat = conversation(protocol, role, payload)
        kwargs = nemotron_options(payload) if protocol == "nemotron_guard" else {}
        if protocol in ("gemma_json", "nemotron_guard"):
            inputs = tokenizer.apply_chat_template(chat, tokenize=True, add_generation_prompt=True,
                                                   return_dict=True, return_tensors="pt", **kwargs).to(model.device)
            decoder = tokenizer.tokenizer
        else:
            text = tokenizer.apply_chat_template(chat, tokenize=False, add_generation_prompt=protocol != "qwen_guard")
            inputs = tokenizer(text, return_tensors="pt", add_special_tokens=False).to(model.device)
            decoder = tokenizer
        if inputs["input_ids"].shape[-1] > 1024:
            raise ValueError("Role input exceeds 1,024 tokens.")
        pad_id = decoder.pad_token_id if decoder.pad_token_id is not None else decoder.eos_token_id
        max_new_tokens = 512 if kwargs or payload.get("task_version") else 192
        max_time = 30
        started = perf_counter()
        with torch.inference_mode():
            tokens = model.generate(**inputs, max_new_tokens=max_new_tokens, max_time=max_time,
                                    do_sample=False, pad_token_id=pad_id)
        generation_ms = round((perf_counter() - started) * 1000, 3)
        completion = tokens[0][inputs["input_ids"].shape[-1]:]
        text = decoder.decode(completion, skip_special_tokens=True)
        if self.on_completion is not None:
            self.on_completion(text, {"input_tokens": inputs["input_ids"].shape[-1],
                                      "generated_tokens": len(completion), "max_new_tokens": max_new_tokens,
                                      "generation_ms": generation_ms})
        try:
            return parse_response(protocol, text, payload)
        except json.JSONDecodeError as exc:
            eos_ids = model.generation_config.eos_token_id
            if isinstance(eos_ids, int):
                eos_ids = [eos_ids]
            generated_tokens = len(completion)
            exc.generation_diagnostics = {
                "generated_tokens": generated_tokens,
                "max_new_tokens": max_new_tokens,
                "ended_with_eos": bool(generated_tokens and completion[-1].item() in (eos_ids or [])),
                "generation_ms": generation_ms,
                "max_time_s": max_time,
                "output_chars": len(text),
                "has_open_brace": "{" in exc.doc,
                "has_close_brace": "}" in exc.doc,
                "json_error_message": exc.msg,
                "json_error_line": exc.lineno,
                "json_error_column": exc.colno,
            }
            raise
