"""Kiểu dữ liệu và giao diện (interface) dùng chung giữa lõi, server và test.

Vai trò 1 (lõi) định nghĩa giao diện; vai trò 2 (server) cài đặt KeyStore và
NonceStore thật; vai trò 3 (test) dùng bản giả (fake) trong tests/fakes.py.
"""
from dataclasses import dataclass
from typing import Mapping, Optional, Protocol


@dataclass(frozen=True)
class Request:
    """Request đã được server tách sẵn, độc lập với framework web."""
    method: str                 # "POST", "get", ... (sẽ được chuẩn hóa thành chữ in hoa)
    target: str                 # request-target THÔ: "/payments?b=2&a=1"
    headers: Mapping[str, str]  # tên header không phân biệt hoa thường
    body: bytes = b""           # byte thô của body (chưa parse JSON)


@dataclass(frozen=True)
class KeyRecord:
    key_id: str
    key: bytes                  # khóa HMAC, tối thiểu 32 byte
    revoked: bool = False


class KeyStore(Protocol):
    def get(self, key_id: str) -> Optional[KeyRecord]:
        """Trả về KeyRecord, hoặc None nếu key_id không tồn tại."""


class NonceStore(Protocol):
    def check_and_add(self, key_id: str, nonce: str, ttl: float) -> bool:
        """Nguyên tử: nếu (key_id, nonce) chưa thấy thì ghi nhớ trong `ttl` giây
        và trả True; nếu đã thấy (còn hạn) thì trả False (replay)."""


class Reason:
    """Mã lý do NỘI BỘ. Tuyệt đối không trả cho client (client chỉ nhận 401 chung)."""
    OK = "ok"
    MALFORMED_HEADER = "malformed_header"
    MALFORMED_REQUEST = "malformed_request"
    UNSUPPORTED_VERSION = "unsupported_version"
    UNKNOWN_KEY = "unknown_key"
    REVOKED_KEY = "revoked_key"
    KEY_INVALID = "key_invalid"
    TIMESTAMP_OUT_OF_WINDOW = "timestamp_out_of_window"
    BAD_SIGNATURE = "bad_signature"
    REPLAY = "replay"
    INTERNAL_ERROR = "internal_error"


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    reason: str                 # một giá trị của Reason (chỉ để ghi log nội bộ)
    key_id: Optional[str] = None
