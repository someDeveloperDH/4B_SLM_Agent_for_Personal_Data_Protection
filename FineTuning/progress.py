"""Throttled terminal progress and elapsed-time estimates."""

from time import monotonic


def duration(seconds):
    minutes, seconds = divmod(max(0, round(seconds)), 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours:02d}:{minutes:02d}:{seconds:02d}"


class Progress:
    def __init__(self, label, total, *, interval=5):
        self.label = label
        self.total = total
        self.interval = interval
        self.started = monotonic()
        self.last_print = self.started
        self.update(0, force=True)

    def update(self, done, *, force=False):
        now = monotonic()
        if not force and done not in (1, self.total) and now - self.last_print < self.interval:
            return
        elapsed = now - self.started
        eta = duration(elapsed * (self.total - done) / done) if done else "계산 중"
        percent = 100 * done / self.total if self.total else 100
        print(f"[{self.label}] {done:,}/{self.total:,} ({percent:.1f}%) · 경과 {duration(elapsed)} · "
              f"예상 남은 시간 {eta}", flush=True)
        self.last_print = now
