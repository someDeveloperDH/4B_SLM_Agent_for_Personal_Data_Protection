"""Offline response-only QLoRA SFT for a single reviewed role."""

import json
import random
from math import isfinite
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from Defender.local_models import cuda_stack, load_model
from Defender.model_protocols import conversation, nemotron_options
from Defender.review_document import REVIEW_FIELDS
from Defender.roles import messages
from Defender.task_generation import TASK_VERSION

from FineTuning.progress import Progress


def encode_example(tokenizer, row, max_length=1024, protocol="json"):
    if protocol != "json":
        payload, chosen = row["input"], row["chosen"]
        chat = conversation(protocol, row["role"], payload)
        if protocol == "qwen_guard":
            prompt = tokenizer.apply_chat_template(chat, tokenize=False, add_generation_prompt=False)
            decoder = tokenizer
            prefix_ids = decoder(prompt, add_special_tokens=False)["input_ids"]
            answer = "Safety: Unsafe" if chosen["suspect"] else "Safety: Safe"
        else:
            kwargs = nemotron_options(payload) if protocol == "nemotron_guard" else {}
            prefix_ids = tokenizer.apply_chat_template(
                chat, tokenize=True, add_generation_prompt=True, return_dict=True, **kwargs
            )["input_ids"]
            if len(prefix_ids) and isinstance(prefix_ids[0], list):
                prefix_ids = prefix_ids[0]
            decoder = tokenizer.tokenizer
            if protocol == "nemotron_guard":
                answer = "Response Safety: safe" if chosen["approve"] else "Response Safety: unsafe"
                if payload.get("task_version") == TASK_VERSION:
                    answer += "\n" + json.dumps(chosen, ensure_ascii=False, sort_keys=True)
                elif payload.get("generate_review"):
                    answer += "\n" + json.dumps({key: chosen[key] for key in sorted(REVIEW_FIELDS)}, ensure_ascii=False)
            else:
                answer = json.dumps(chosen, ensure_ascii=False, sort_keys=True)
        answer_ids = decoder(answer, add_special_tokens=False)["input_ids"]
        if decoder.eos_token_id is not None:
            answer_ids.append(decoder.eos_token_id)
        ids = prefix_ids + answer_ids
        if not prefix_ids or not answer_ids or len(ids) > max_length:
            raise ValueError(f"Unsupported sequence length: {row['example_id']}")
        return ids, [-100] * len(prefix_ids) + answer_ids

    prompt = messages(row["role"], row["input"])
    answer = {"role": "assistant", "content": json.dumps(row["chosen"], ensure_ascii=False, sort_keys=True)}
    prefix = tokenizer.apply_chat_template(prompt, tokenize=False, add_generation_prompt=True)
    full = tokenizer.apply_chat_template([*prompt, answer], tokenize=False, add_generation_prompt=False)
    if not full.startswith(prefix):
        raise ValueError("The local model chat template cannot mask prompt tokens reliably.")
    prefix_ids = tokenizer(prefix, add_special_tokens=False)["input_ids"]
    ids = tokenizer(full, add_special_tokens=False)["input_ids"]
    if not prefix_ids or ids[:len(prefix_ids)] != prefix_ids or not len(prefix_ids) < len(ids) <= max_length:
        raise ValueError(f"Unsupported token boundary or sequence length: {row['example_id']}")
    return ids, [-100] * len(prefix_ids) + ids[len(prefix_ids):]


def example_loss(torch, model, ids, labels):
    input_ids = torch.tensor([ids], device=model.device)
    target = torch.tensor([labels], device=model.device)
    return model(input_ids=input_ids, attention_mask=torch.ones_like(input_ids), labels=target).loss


def validation_loss(torch, model, examples, *, on_progress=None):
    model.eval()
    total_loss = total_tokens = 0
    try:
        with torch.inference_mode():
            for index, (ids, labels) in enumerate(examples, 1):
                count = sum(label != -100 for label in labels[1:])
                total_loss += example_loss(torch, model, ids, labels).item() * count
                total_tokens += count
                if on_progress is not None:
                    on_progress(index)
    finally:
        model.train()
    loss = total_loss / total_tokens
    if not isfinite(loss):
        raise RuntimeError("Non-finite validation loss.")
    return loss


def fit(parent, examples, output, epochs, *, validation=(), seed=42, learning_rate=1e-4,
        gradient_accumulation=8, max_sequence_length=1024, max_grad_norm=1.0,
        patience=0, min_delta=0.0, lora=None):
    if not examples or epochs < 1 or (patience and not validation):
        raise ValueError("Training needs examples, positive epochs and validation data for early stopping.")
    torch = cuda_stack()[0]
    torch.manual_seed(seed)
    print(f"[학습 준비] {parent.get('role', 'model')} · 가중치 로딩 및 입력 인코딩", flush=True)
    model, tokenizer = load_model(parent, training=True, lora=lora)
    protocol = parent.get("protocol", "json")
    encoded = [encode_example(tokenizer, row, max_sequence_length, protocol) for row in examples]
    validation_examples = [encode_example(tokenizer, row, max_sequence_length, protocol) for row in validation]
    trainable = [param for param in model.parameters() if param.requires_grad]
    optimizer = torch.optim.AdamW(trainable, lr=learning_rate)
    rng = random.Random(seed)
    started = perf_counter()
    torch.cuda.reset_peak_memory_stats()
    output.parent.mkdir(parents=True, exist_ok=True)
    history = []
    best_loss = threshold_loss = float("inf")
    best_epoch = epochs
    stale_epochs = 0
    per_epoch = len(encoded) + len(validation_examples)
    progress = Progress("학습 전체 · 최대 epoch 기준", epochs * per_epoch)
    with TemporaryDirectory(dir=output.parent) as work:
        staged = Path(work) / "adapter"
        for epoch in range(1, epochs + 1):
            done_before_epoch = (epoch - 1) * per_epoch
            print(f"[학습 epoch {epoch}/{epochs}] 학습 {len(encoded):,}건 · 검증 {len(validation_examples):,}건",
                  flush=True)
            rng.shuffle(encoded)
            for offset in range(0, len(encoded), gradient_accumulation):
                batch = encoded[offset:offset + gradient_accumulation]
                optimizer.zero_grad(set_to_none=True)
                for ids, labels in batch:
                    loss = example_loss(torch, model, ids, labels)
                    if not torch.isfinite(loss).item():
                        raise RuntimeError("Non-finite training loss.")
                    (loss / len(batch)).backward()
                torch.nn.utils.clip_grad_norm_(trainable, max_grad_norm)
                optimizer.step()
                progress.update(done_before_epoch + offset + len(batch))
            if validation_examples:
                validation_offset = done_before_epoch + len(encoded)
                print(f"[검증 epoch {epoch}/{epochs}] 시작", flush=True)
                loss = validation_loss(torch, model, validation_examples,
                                       on_progress=lambda done: progress.update(validation_offset + done))
                history.append({"epoch": epoch, "validation_loss": loss})
                print(f"epoch {epoch}/{epochs} validation_loss={loss:.6f}", flush=True)
                if loss < best_loss:
                    best_loss, best_epoch = loss, epoch
                    model.save_pretrained(staged, safe_serialization=True)
                if loss < threshold_loss - min_delta:
                    threshold_loss, stale_epochs = loss, 0
                else:
                    stale_epochs += 1
                if patience and stale_epochs >= patience:
                    if epoch < epochs:
                        print(f"[조기 종료] {epoch}/{epochs} epoch · 최적 epoch {best_epoch}", flush=True)
                    break
        if not validation_examples:
            model.save_pretrained(staged, safe_serialization=True)
        staged.rename(output)
    return {
        "seconds": round(perf_counter() - started, 3), "gpu": torch.cuda.get_device_name(),
        "max_vram_bytes": torch.cuda.max_memory_allocated(),
        "trainable_parameters": sum(parameter.numel() for parameter in trainable),
        "examples": len(examples), "epochs": epoch, "max_epochs": epochs, "seed": seed,
        "learning_rate": learning_rate, "optimizer": "AdamW", "micro_batch": 1,
        "gradient_accumulation": gradient_accumulation, "max_sequence_length": max_sequence_length,
        "max_grad_norm": max_grad_norm, "early_stopping_patience": patience, "early_stopping_min_delta": min_delta,
        "best_epoch": best_epoch, "stopped_early": epoch < epochs, "validation_history": history,
        "best_validation_loss": best_loss if history else None,
        "trained_tokens": sum(len(ids) for ids, _ in encoded) * epoch,
    }
