"""In-memory event store + JSONL audit log + live statistics for the dashboard."""
from __future__ import annotations

import json
import threading
import time
from collections import Counter, deque
from pathlib import Path

LOG_PATH = Path(__file__).resolve().parent.parent / "data" / "events.jsonl"
BUCKET_SECONDS = 5
N_BUCKETS = 72   # 6 minutes of timeline


class EventStore:
    def __init__(self, max_events: int = 2000, log_path: Path | None = LOG_PATH):
        self.events: deque[dict] = deque(maxlen=max_events)
        self.lock = threading.Lock()
        self.started = time.time()
        self.total = 0
        self.blocked = 0
        self.monitored = 0
        self.by_category: Counter = Counter()
        self.by_method: Counter = Counter()
        self.top_ips: Counter = Counter()
        self.latencies: deque[float] = deque(maxlen=2000)
        self.buckets: dict[int, list[int]] = {}   # bucket -> [allowed, blocked]
        self.log_path = log_path
        if log_path:
            log_path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, event: dict) -> None:
        now = time.time()
        event["ts"] = now
        with self.lock:
            self.events.appendleft(event)
            self.total += 1
            self.by_method[event.get("method", "?")] += 1
            b = int(now // BUCKET_SECONDS)
            cell = self.buckets.setdefault(b, [0, 0])
            if event["action"] == "block":
                self.top_ips[event.get("ip", "?")] += 1
                self.by_category[event.get("category") or "other"] += 1
                if event.get("blocked"):
                    self.blocked += 1
                    cell[1] += 1
                else:
                    self.monitored += 1
                    cell[1] += 1
            else:
                cell[0] += 1
            self.latencies.append(event.get("latency_ms", 0.0))
            for k in [k for k in self.buckets if k < b - N_BUCKETS]:
                del self.buckets[k]
        if self.log_path and event["action"] == "block":
            try:
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(event, ensure_ascii=False) + "\n")
            except OSError:
                pass

    def clear(self) -> None:
        with self.lock:
            self.events.clear()
            self.total = self.blocked = self.monitored = 0
            self.by_category.clear(); self.by_method.clear(); self.top_ips.clear()
            self.latencies.clear(); self.buckets.clear()

    def recent(self, limit: int = 100, action: str | None = None) -> list[dict]:
        with self.lock:
            evs = [e for e in self.events if not action or e["action"] == action]
        return evs[:limit]

    def stats(self) -> dict:
        with self.lock:
            lat = sorted(self.latencies)
            now_b = int(time.time() // BUCKET_SECONDS)
            timeline = []
            for b in range(now_b - N_BUCKETS + 1, now_b + 1):
                a, bl = self.buckets.get(b, [0, 0])
                timeline.append({"t": b * BUCKET_SECONDS, "allowed": a, "blocked": bl})
            detected = self.blocked + self.monitored
            return {
                "uptime_s": round(time.time() - self.started),
                "total": self.total, "blocked": self.blocked, "monitored": self.monitored,
                "allowed": self.total - detected,
                "block_rate": round(detected / self.total, 4) if self.total else 0.0,
                "categories": dict(self.by_category.most_common()),
                "methods": dict(self.by_method),
                "top_ips": self.top_ips.most_common(5),
                "latency_avg_ms": round(sum(lat) / len(lat), 3) if lat else 0.0,
                "latency_p95_ms": round(lat[int(len(lat) * 0.95) - 1], 3) if len(lat) > 20 else (round(lat[-1], 3) if lat else 0.0),
                "timeline": timeline,
            }


class RateLimiter:
    """Sliding-window per-IP limiter (requests per 60 s). limit<=0 disables it."""

    def __init__(self, limit: int = 0):
        self.limit = limit
        self.hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def allow(self, ip: str) -> bool:
        if self.limit <= 0:
            return True
        now = time.time()
        with self._lock:
            q = self.hits.setdefault(ip, deque())
            while q and q[0] < now - 60:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            if len(self.hits) > 5000:
                self.hits = {k: v for k, v in self.hits.items() if v and v[-1] > now - 60}
            return True
