"""Bảng mã lỗi công khai của API (đặc tả: docs/api-v1.0.md).

Lỗi xác thực dùng hmacauth.PUBLIC_STATUS / PUBLIC_ERROR (401, "unauthorized"):
chỉ MỘT phản hồi cho mọi nguyên nhân. Các lỗi dưới đây chỉ được trả SAU KHI
request đã xác thực thành công (trừ 413, xảy ra trước khi băm body).
"""

MAX_BODY_BYTES = 16 * 1024      # giới hạn body trước khi băm (chống tốn CPU/bộ nhớ)

BAD_REQUEST = (400, {"error": "bad_request"})
NOT_FOUND = (404, {"error": "not_found"})
METHOD_NOT_ALLOWED = (405, {"error": "method_not_allowed"})
PAYLOAD_TOO_LARGE = (413, {"error": "payload_too_large"})
INTERNAL_ERROR = (500, {"error": "internal_error"})
