"""Phía client: tạo các header xác thực cho một request."""
import secrets
import time
from typing import Dict, Optional
from urllib.parse import urlsplit

from .canonical import (
    HEADER_KEY_ID, HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP, HEADER_VERSION,
    MIN_KEY_BYTES, VERSION, build_canonical_string, compute_signature,
)


def generate_key() -> bytes:
    """Sinh khóa HMAC ngẫu nhiên 32 byte (dùng cho thí nghiệm, không hard-code)."""
    return secrets.token_bytes(MIN_KEY_BYTES)


def generate_nonce() -> str:
    """16 byte ngẫu nhiên từ CSPRNG, dạng hex thường (32 ký tự)."""
    return secrets.token_hex(16)


def sign_request(
    key_id: str,
    key: bytes,
    method: str,
    url: str,
    body: bytes = b"",
    *,
    timestamp: Optional[int] = None,
    nonce: Optional[str] = None,
) -> Dict[str, str]:
    """Trả về dict 5 header cần gắn vào request.

    `url` có thể là đường dẫn ("/payments?x=1") hoặc URL đầy đủ.
    `timestamp` và `nonce` chỉ truyền tay khi test; bình thường để tự sinh.
    """
    parts = urlsplit(url)
    ts = int(time.time()) if timestamp is None else timestamp
    nn = generate_nonce() if nonce is None else nonce
    canonical = build_canonical_string(
        method, parts.path or "/", parts.query, body, key_id, ts, nn
    )
    return {
        HEADER_VERSION: VERSION,
        HEADER_KEY_ID: key_id,
        HEADER_TIMESTAMP: str(ts),
        HEADER_NONCE: nn,
        HEADER_SIGNATURE: compute_signature(key, canonical),
    }
