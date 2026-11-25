"""Key store: khóa theo từng client (key_id), thu hồi được, nạp từ file hoặc bộ nhớ.

Định dạng file JSON (khóa là hex, KHÔNG commit file này; thư mục keys/ đã được gitignore):

    {"keys": [{"key_id": "client-a", "key": "<64 hex>", "revoked": false}]}
"""
import json
import os
import tempfile
import threading
from typing import Dict, List, Optional

from hmacauth import KeyRecord
from hmacauth.canonical import KEY_ID_RE, MIN_KEY_BYTES


class KeyStoreError(ValueError):
    """File khóa sai định dạng hoặc khóa không hợp lệ."""


class InMemoryKeyStore:
    """Cài đặt giao diện hmacauth.KeyStore, an toàn đa luồng.

    Nếu có `path`, mọi thay đổi (add, revoke) được ghi xuống file một cách nguyên tử.
    """

    def __init__(self, path: Optional[str] = None):
        self._lock = threading.Lock()
        self._records: Dict[str, KeyRecord] = {}
        self._path = path

    # --- giao diện KeyStore -------------------------------------------------
    def get(self, key_id: str) -> Optional[KeyRecord]:
        with self._lock:
            return self._records.get(key_id)

    # --- quản lý ------------------------------------------------------------
    def add(self, key_id: str, key: bytes) -> None:
        self._add(key_id, key, revoked=False)

    def _add(self, key_id: str, key: bytes, revoked: bool) -> None:
        if not KEY_ID_RE.match(key_id):
            raise KeyStoreError("key_id không hợp lệ")
        if not isinstance(key, (bytes, bytearray)) or len(key) < MIN_KEY_BYTES:
            raise KeyStoreError("khóa phải dài tối thiểu %d byte" % MIN_KEY_BYTES)
        with self._lock:
            if key_id in self._records:
                raise KeyStoreError("key_id đã tồn tại (hãy thu hồi và cấp key_id mới)")
            self._records[key_id] = KeyRecord(key_id, bytes(key), revoked)
            self._persist()

    def revoke(self, key_id: str) -> bool:
        """Thu hồi khóa. Trả False nếu key_id không tồn tại. Thu hồi là vĩnh viễn."""
        with self._lock:
            rec = self._records.get(key_id)
            if rec is None:
                return False
            self._records[key_id] = KeyRecord(rec.key_id, rec.key, True)
            self._persist()
            return True

    def key_ids(self) -> List[str]:
        with self._lock:
            return sorted(self._records)

    # --- file ---------------------------------------------------------------
    @classmethod
    def from_file(cls, path: str) -> "InMemoryKeyStore":
        store = cls()                       # chưa gắn path để khi nạp không ghi lại file
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            for item in data["keys"]:
                store._add(item["key_id"], bytes.fromhex(item["key"]),
                           bool(item.get("revoked", False)))
        except KeyStoreError:
            raise
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            # Không đưa nội dung file (có thể chứa khóa) vào thông báo lỗi.
            raise KeyStoreError("không đọc được file khóa: %s" % type(exc).__name__) from None
        store._path = path
        return store

    def _persist(self) -> None:
        if self._path is None:
            return
        data = {"keys": [
            {"key_id": r.key_id, "key": r.key.hex(), "revoked": r.revoked}
            for r in sorted(self._records.values(), key=lambda r: r.key_id)
        ]}
        directory = os.path.dirname(os.path.abspath(self._path))
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".keys-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            os.replace(tmp, self._path)      # ghi nguyên tử, không để file dở dang
        except BaseException:
            if os.path.exists(tmp):
                os.remove(tmp)
            raise
