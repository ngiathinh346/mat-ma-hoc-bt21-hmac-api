"""Bản giả (fake) của KeyStore và NonceStore, chỉ dùng trong test của lõi.

Server thật (vai trò 2) sẽ cài đặt bản riêng; các test tích hợp dùng bản thật.
"""
import time

from hmacauth import KeyRecord


class InMemoryKeyStore:
    def __init__(self):
        self._records = {}

    def add(self, key_id, key, revoked=False):
        self._records[key_id] = KeyRecord(key_id, key, revoked)

    def revoke(self, key_id):
        r = self._records[key_id]
        self._records[key_id] = KeyRecord(r.key_id, r.key, True)

    def get(self, key_id):
        return self._records.get(key_id)


class InMemoryNonceStore:
    def __init__(self, clock=time.time):
        self._seen = {}
        self._clock = clock

    def check_and_add(self, key_id, nonce, ttl):
        now = self._clock()
        for k in [k for k, exp in self._seen.items() if exp <= now]:
            del self._seen[k]
        k = (key_id, nonce)
        if k in self._seen:
            return False
        self._seen[k] = now + ttl
        return True

    def __len__(self):
        return len(self._seen)


class BrokenNonceStore:
    """Mô phỏng nonce store bị lỗi, để kiểm tra hành vi fail-closed."""
    def check_and_add(self, key_id, nonce, ttl):
        raise RuntimeError("store down")
