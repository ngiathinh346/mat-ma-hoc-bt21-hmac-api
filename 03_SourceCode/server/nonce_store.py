"""Nonce store trong bộ nhớ: nguyên tử, tách theo key_id, tự xóa bản ghi quá hạn.

Cài đặt giao diện hmacauth.NonceStore. Verifier chỉ gọi check_and_add SAU KHI chữ ký
đã đúng, với ttl = 2W (xem spec mục 4).
"""
import heapq
import threading
import time
from typing import Callable, Dict, List, Tuple

DEFAULT_MAX_PER_KEY = 100_000


class NonceStoreFull(RuntimeError):
    """Một key_id đã có quá nhiều nonce còn hạn. Verifier bắt lỗi này và từ chối (fail-closed)."""


class NonceStore:
    def __init__(
        self,
        clock: Callable[[], float] = time.time,
        max_per_key: int = DEFAULT_MAX_PER_KEY,
    ):
        self._clock = clock
        self._max = max_per_key
        self._lock = threading.Lock()
        self._seen: Dict[str, Dict[str, float]] = {}      # key_id -> {nonce: thời điểm hết hạn}
        self._heap: List[Tuple[float, str, str]] = []     # (hết hạn, key_id, nonce)

    def check_and_add(self, key_id: str, nonce: str, ttl: float) -> bool:
        """True nếu (key_id, nonce) mới và đã được ghi nhớ `ttl` giây; False nếu là replay."""
        if ttl <= 0:
            raise ValueError("ttl phải dương")
        with self._lock:                  # một khóa duy nhất: kiểm tra và ghi là một bước nguyên tử
            now = self._clock()
            self._purge(now)
            nonces = self._seen.setdefault(key_id, {})
            if nonce in nonces:
                return False
            if len(nonces) >= self._max:
                raise NonceStoreFull()
            expires = now + ttl
            nonces[nonce] = expires
            heapq.heappush(self._heap, (expires, key_id, nonce))
            return True

    def _purge(self, now: float) -> None:
        heap = self._heap
        while heap and heap[0][0] < now:      # còn hiệu lực đến HẾT thời điểm hết hạn
            _, key_id, nonce = heapq.heappop(heap)
            nonces = self._seen.get(key_id)
            if nonces is not None:
                nonces.pop(nonce, None)
                if not nonces:
                    del self._seen[key_id]

    def __len__(self) -> int:
        with self._lock:
            self._purge(self._clock())
            return sum(len(v) for v in self._seen.values())

    def count(self, key_id: str) -> int:
        with self._lock:
            self._purge(self._clock())
            return len(self._seen.get(key_id, ()))
