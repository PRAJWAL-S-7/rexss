"""Cache abstraction supporting Redis with automatic in-memory TTL fallback."""

from __future__ import annotations

import json
import threading
import time
from typing import Any


class ScanCache:
    """Thread-safe scan/response cache backed by Redis when reachable, else memory."""

    def __init__(self, redis_url: str = "", default_ttl_seconds: int = 300) -> None:
        self.default_ttl = default_ttl_seconds
        self.backend = "memory"
        self._redis = None
        self._lock = threading.Lock()
        self._memory: dict[str, tuple[float, str]] = {}

        if redis_url:
            try:
                import redis

                client = redis.from_url(redis_url, decode_responses=True, socket_connect_timeout=2)
                client.ping()
                self._redis = client
                self.backend = "redis"
            except Exception:
                self._redis = None
                self.backend = "memory"

    def get(self, key: str) -> dict[str, Any] | None:
        if self._redis is not None:
            try:
                raw = self._redis.get(key)
                return json.loads(raw) if raw else None
            except Exception:
                return None

        with self._lock:
            entry = self._memory.get(key)
            if not entry:
                return None
            expires_at, raw = entry
            if time.time() > expires_at:
                del self._memory[key]
                return None
            return json.loads(raw)

    def set(self, key: str, value: dict[str, Any], ttl_seconds: int | None = None) -> None:
        ttl = ttl_seconds if ttl_seconds is not None else self.default_ttl
        serialized = json.dumps(value)
        if self._redis is not None:
            try:
                self._redis.setex(key, ttl, serialized)
                return
            except Exception:
                pass

        with self._lock:
            self._memory[key] = (time.time() + ttl, serialized)

    def ping(self) -> bool:
        if self._redis is not None:
            try:
                return bool(self._redis.ping())
            except Exception:
                return False
        return True
