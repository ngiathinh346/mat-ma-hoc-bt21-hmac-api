"""Canonical request và tính chữ ký HMAC-SHA-256 (đặc tả: docs/spec-v1.0.md).

Chỉ dùng thư viện chuẩn (hmac, hashlib, secrets). Không tự cài đặt primitive.
"""
import hashlib
import hmac
import re
from typing import Optional, Union

VERSION = "1"
MIN_KEY_BYTES = 32

HEADER_VERSION = "X-Auth-Version"
HEADER_KEY_ID = "X-Key-Id"
HEADER_TIMESTAMP = "X-Timestamp"
HEADER_NONCE = "X-Nonce"
HEADER_SIGNATURE = "X-Signature"

KEY_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
TIMESTAMP_RE = re.compile(r"^(0|[1-9][0-9]{0,11})$")   # số nguyên không có số 0 đứng đầu
NONCE_RE = re.compile(r"^[0-9a-f]{32}$")                # 16 byte, hex thường
SIGNATURE_RE = re.compile(r"^[0-9a-f]{64}$")            # 32 byte, hex thường
METHOD_RE = re.compile(r"^[A-Z]{1,10}$")

_UNRESERVED = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)
_HEX = frozenset("0123456789abcdefABCDEF")


def _encode_component(text: str, safe: str = "") -> str:
    """Chuẩn hóa percent-encoding về MỘT dạng duy nhất.

    - %XX của ký tự unreserved (A-Z a-z 0-9 - . _ ~) được giải mã ("%7e" -> "~").
    - Mọi ký tự khác được mã hóa UTF-8 và viết bằng CHỮ HOA ("%2f" -> "%2F").
    - Ký tự thô không thuộc unreserved/safe được mã hóa (kể cả xuống dòng).
    - Dấu "%" lẻ (không theo sau bởi 2 chữ số hex) được mã hóa thành "%25".
    - "+" được coi là ký tự thường (mã hóa thành "%2B"), KHÔNG hiểu là khoảng trắng.
    """
    out = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "%":
            if i + 2 < n and text[i + 1] in _HEX and text[i + 2] in _HEX:
                byte = int(text[i + 1:i + 3], 16)
                c = chr(byte)
                if byte < 128 and c in _UNRESERVED:
                    out.append(c)
                else:
                    out.append("%%%02X" % byte)
                i += 3
            else:
                out.append("%25")
                i += 1
        elif ch in _UNRESERVED or ch in safe:
            out.append(ch)
            i += 1
        else:
            for b in ch.encode("utf-8"):
                out.append("%%%02X" % b)
            i += 1
    return "".join(out)


def split_target(target: str) -> tuple:
    """Tách request-target thô thành (path, query). Bỏ phần fragment nếu có."""
    target = target.split("#", 1)[0]
    path, _, query = target.partition("?")
    return path, query


def canonical_path(path: str) -> str:
    if not path.startswith("/"):
        raise ValueError("path phải bắt đầu bằng '/'")
    return _encode_component(path, safe="/")


def canonical_query(query: str) -> str:
    """Mỗi tham số thành k=v đã chuẩn hóa, sắp xếp tăng dần rồi nối bằng '&'."""
    pairs = []
    for part in query.split("&"):
        if part == "":
            continue
        k, _, v = part.partition("=")
        pairs.append((_encode_component(k), _encode_component(v)))
    pairs.sort()
    return "&".join("%s=%s" % (k, v) for k, v in pairs)


def body_sha256_hex(body: Optional[bytes]) -> str:
    if body is None:
        body = b""
    if not isinstance(body, (bytes, bytearray)):
        raise TypeError("body phải là bytes")
    return hashlib.sha256(body).hexdigest()


def build_canonical_string(
    method: str,
    path: str,
    query: str,
    body: Optional[bytes],
    key_id: str,
    timestamp: Union[int, str],
    nonce: str,
) -> str:
    """Dựng canonical string gồm 8 dòng nối bằng '\\n' (không có '\\n' cuối).

    `path` và `query` là dạng THÔ lấy từ request (query không có dấu '?').
    Ném ValueError nếu bất kỳ trường nào sai định dạng.
    """
    method = method.upper()
    if not METHOD_RE.match(method):
        raise ValueError("method không hợp lệ")
    if not KEY_ID_RE.match(key_id):
        raise ValueError("key_id không hợp lệ")
    ts = str(timestamp)
    if not TIMESTAMP_RE.match(ts):
        raise ValueError("timestamp không hợp lệ")
    if not NONCE_RE.match(nonce):
        raise ValueError("nonce không hợp lệ")
    return "\n".join([
        VERSION,
        method,
        canonical_path(path),
        canonical_query(query),
        body_sha256_hex(body),
        key_id,
        ts,
        nonce,
    ])


def compute_signature(key: bytes, canonical: str) -> str:
    """HMAC-SHA-256 của canonical string, trả về 64 ký tự hex thường."""
    if not isinstance(key, (bytes, bytearray)) or len(key) < MIN_KEY_BYTES:
        raise ValueError("khóa phải là bytes và dài tối thiểu %d byte" % MIN_KEY_BYTES)
    return hmac.new(bytes(key), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
