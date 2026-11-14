"""Phía server: xác minh request theo thứ tự cố định trong spec (fail-closed)."""
import hmac

from .canonical import (
    HEADER_KEY_ID, HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP, HEADER_VERSION,
    KEY_ID_RE, NONCE_RE, SIGNATURE_RE, TIMESTAMP_RE, VERSION,
    build_canonical_string, compute_signature, split_target,
)
from .interfaces import KeyStore, NonceStore, Reason, Request, VerifyResult

DEFAULT_WINDOW = 60          # giây (W). TTL của nonce = 2 * W.
PUBLIC_ERROR = {"error": "unauthorized"}   # phản hồi DUY NHẤT trả cho client khi lỗi xác thực
PUBLIC_STATUS = 401

_DUMMY_KEY = b"\x00" * 32    # chỉ để cân bằng thời gian khi key_id không tồn tại


def verify_request(
    request: Request,
    key_store: KeyStore,
    nonce_store: NonceStore,
    now: float,
    window: float = DEFAULT_WINDOW,
) -> VerifyResult:
    """Xác minh request. Mọi lỗi, kể cả ngoại lệ bất ngờ, đều dẫn đến ok=False."""
    try:
        return _verify(request, key_store, nonce_store, now, window)
    except Exception:
        return VerifyResult(False, Reason.INTERNAL_ERROR)


def _verify(request, key_store, nonce_store, now, window) -> VerifyResult:
    h = {str(k).lower(): v for k, v in request.headers.items()}
    names = (HEADER_VERSION, HEADER_KEY_ID, HEADER_TIMESTAMP, HEADER_NONCE, HEADER_SIGNATURE)
    values = [h.get(n.lower()) for n in names]

    # Bước 1: đủ header và đúng định dạng
    if any(not isinstance(v, str) for v in values):
        return VerifyResult(False, Reason.MALFORMED_HEADER)
    version, key_id, ts_text, nonce, signature = values
    if version != VERSION:
        return VerifyResult(False, Reason.UNSUPPORTED_VERSION)
    if not (KEY_ID_RE.match(key_id) and TIMESTAMP_RE.match(ts_text)
            and NONCE_RE.match(nonce) and SIGNATURE_RE.match(signature)):
        return VerifyResult(False, Reason.MALFORMED_HEADER)

    path, query = split_target(request.target)
    try:
        canonical = build_canonical_string(
            request.method, path, query, request.body, key_id, ts_text, nonce
        )
    except (ValueError, TypeError):
        return VerifyResult(False, Reason.MALFORMED_REQUEST)

    # Bước 2: tra key_id (tính MAC giả để thời gian xử lý không lộ key_id có tồn tại hay không)
    record = key_store.get(key_id)
    if record is None or record.revoked:
        compute_signature(_DUMMY_KEY, canonical)
        reason = Reason.UNKNOWN_KEY if record is None else Reason.REVOKED_KEY
        return VerifyResult(False, reason, key_id)

    # Bước 3: cửa sổ thời gian |now - timestamp| <= W
    if abs(now - int(ts_text)) > window:
        return VerifyResult(False, Reason.TIMESTAMP_OUT_OF_WINDOW, key_id)

    # Bước 4: tính lại HMAC, so sánh hằng thời gian
    try:
        expected = compute_signature(record.key, canonical)
    except ValueError:
        return VerifyResult(False, Reason.KEY_INVALID, key_id)
    if not hmac.compare_digest(expected.encode("ascii"), signature.encode("ascii")):
        return VerifyResult(False, Reason.BAD_SIGNATURE, key_id)

    # Bước 5: chỉ khi chữ ký ĐÚNG mới ghi nonce (tránh kẻ tấn công làm đầy nonce store)
    if not nonce_store.check_and_add(key_id, nonce, ttl=2 * window):
        return VerifyResult(False, Reason.REPLAY, key_id)

    return VerifyResult(True, Reason.OK, key_id)
