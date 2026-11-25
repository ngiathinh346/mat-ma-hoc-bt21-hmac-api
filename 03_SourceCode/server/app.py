"""Server Flask mô phỏng API thanh toán, xác thực mọi request bằng hmacauth.

Thứ tự xử lý: giới hạn kích thước body -> xác minh HMAC (mọi đường dẫn) ->
định tuyến và nghiệp vụ. Mọi lỗi xác thực trả đúng một phản hồi 401.
"""
import logging
import time
from typing import Callable, Optional

from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge

from hmacauth import DEFAULT_WINDOW, PUBLIC_ERROR, PUBLIC_STATUS, Request, verify_request

from . import errors
from .nonce_store import NonceStore
from .payments import PAYMENT_ID_RE, PaymentStore, parse_payment

log = logging.getLogger("hmacserver")


def _raw_target() -> str:
    """Request-target THÔ (chưa giải mã), đúng như client đã ký."""
    raw = request.environ.get("RAW_URI") or request.environ.get("REQUEST_URI")
    if raw:
        return raw
    qs = request.environ.get("QUERY_STRING", "")
    return request.environ.get("PATH_INFO", "/") + ("?" + qs if qs else "")


def _error(pair):
    status, body = pair
    return jsonify(body), status


def create_app(
    key_store,
    nonce_store=None,
    payment_store: Optional[PaymentStore] = None,
    window: float = DEFAULT_WINDOW,
    clock: Callable[[], float] = time.time,
) -> Flask:
    """`clock` có thể thay bằng đồng hồ giả để test lệch giờ mà không cần sleep."""
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = errors.MAX_BODY_BYTES
    payments = payment_store or PaymentStore()
    nonce_store = nonce_store if nonce_store is not None else NonceStore(clock=clock)

    @app.before_request
    def authenticate():
        body = request.get_data()       # byte thô; ném RequestEntityTooLarge nếu quá lớn
        req = Request(
            method=request.method,
            target=_raw_target(),
            headers={k: v for k, v in request.headers.items()},
            body=body,
        )
        result = verify_request(req, key_store, nonce_store, clock(), window)
        if not result.ok:
            # Lý do chi tiết CHỈ vào log. Không ghi khóa, chữ ký, body hay header.
            log.warning(
                "auth_failed reason=%s key_id=%s method=%s path=%r remote=%s",
                result.reason, result.key_id, request.method, request.path, request.remote_addr,
            )
            return jsonify(PUBLIC_ERROR), PUBLIC_STATUS
        g.key_id = result.key_id
        return None

    @app.errorhandler(RequestEntityTooLarge)
    def too_large(_exc):
        return _error(errors.PAYLOAD_TOO_LARGE)

    @app.errorhandler(HTTPException)
    def http_error(exc):
        if exc.code == 405:
            return _error(errors.METHOD_NOT_ALLOWED)
        return _error(errors.NOT_FOUND if exc.code == 404 else errors.BAD_REQUEST)

    @app.errorhandler(Exception)
    def unexpected(exc):
        log.error("unhandled_error type=%s", type(exc).__name__)
        return _error(errors.INTERNAL_ERROR)

    @app.post("/payments")
    def create_payment():
        payment = parse_payment(request.get_data())
        if payment is None:
            return _error(errors.BAD_REQUEST)
        return jsonify(payments.create(g.key_id, payment)), 201

    @app.get("/payments/<payment_id>")
    def get_payment(payment_id):
        record = PAYMENT_ID_RE.match(payment_id) and payments.get(g.key_id, payment_id)
        if not record:
            return _error(errors.NOT_FOUND)
        return jsonify(record), 200

    return app
