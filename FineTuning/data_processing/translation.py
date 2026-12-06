"""Translate public English source text locally and cache the Korean result."""

import sqlite3
from contextlib import closing
from hashlib import sha256

MODEL = "Helsinki-NLP/opus-mt-tc-big-en-ko"
REVISION = "ae8606b7b29a495f31ce679cee2007f536a3a5ce"
TOKENIZER = "Hans-Mueller/opus-mt-tc-big-en-ko"
TOKENIZER_REVISION = "e51571af2a12feb94888de91c9e541cda2f5ec6b"
BATCH_SIZE = 16


class KoreanTranslator:
    def __init__(self, cache):
        self.cache = cache
        self.model = None

    def load(self):
        import torch
        from transformers import MarianMTModel, MarianTokenizer

        self.torch = torch
        self.device = "cuda" if torch.cuda.is_available() else "cpu"
        print(f"영어→한국어 번역 모델 준비: {MODEL} ({self.device})", flush=True)
        self.tokenizer = MarianTokenizer.from_pretrained(TOKENIZER, revision=TOKENIZER_REVISION)
        self.model = MarianMTModel.from_pretrained(MODEL, revision=REVISION, use_safetensors=True)
        self.model.to(self.device).eval()

    def translate(self, texts):
        self.cache.parent.mkdir(parents=True, exist_ok=True)
        keys = {text: sha256(f"{MODEL}:{REVISION}:{TOKENIZER_REVISION}:{text}".encode()).hexdigest() for text in texts}
        with closing(sqlite3.connect(self.cache, timeout=30)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS translations (key TEXT PRIMARY KEY, korean TEXT NOT NULL)")
            results = {}
            for text, key in keys.items():
                row = db.execute("SELECT korean FROM translations WHERE key = ?", (key,)).fetchone()
                if row:
                    results[text] = row[0]
            missing = [text for text in keys if text not in results]
            if missing:
                if self.model is None:
                    self.load()
                inputs = self.tokenizer(missing, return_tensors="pt", padding=True).to(self.device)
                with self.torch.inference_mode():
                    generated = self.model.generate(**inputs, max_new_tokens=160, do_sample=False, num_beams=4)
                for text, korean in zip(missing, self.tokenizer.batch_decode(generated, skip_special_tokens=True),
                                        strict=True):
                    results[text] = " ".join(korean.split())
                db.executemany("INSERT OR IGNORE INTO translations VALUES (?, ?)",
                               [(keys[text], results[text]) for text in missing])
        return [results[text] for text in texts]
