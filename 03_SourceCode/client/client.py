"""Client mẫu: ký request bằng hmacauth rồi gửi qua requests."""
import json
import time
from typing import Callable, Optional

import requests

from hmacauth import sign_request


class ApiClient:
    def __init__(
        self,
        base_url: str,
        key_id: str,
        key: bytes,
        session=None,
        clock: Callable[[], float] = time.time,
        timeout: float = 5.0,
    ):
        self.base_url = base_url.rstrip("/")
        self.key_id = key_id
        self._key = key
        self._session = session or requests.Session()
        self._clock = clock
        self._timeout = timeout

    def __repr__(self):        # không bao giờ để lộ khóa qua repr/log
        return "ApiClient(base_url=%r, key_id=%r)" % (self.base_url, self.key_id)

    def request(
        self,
        method: str,
        path: str,
        body: bytes = b"",
        *,
        timestamp: Optional[int] = None,
        nonce: Optional[str] = None,
    ) -> requests.Response:
        """Ký và gửi. `timestamp`/`nonce` chỉ truyền tay để mô phỏng tấn công và lệch giờ."""
        ts = int(self._clock()) if timestamp is None else timestamp
        headers = sign_request(self.key_id, self._key, method, path, body,
                               timestamp=ts, nonce=nonce)
        if body:
            headers["Content-Type"] = "application/json"
        return self._session.request(
            method, self.base_url + path, headers=headers,
            data=body or None, timeout=self._timeout,
        )

    def create_payment(self, src: str, dst: str, amount: int, currency: str = "VND", **kw):
        body = json.dumps(
            {"from": src, "to": dst, "amount": amount, "currency": currency},
            separators=(",", ":"),
        ).encode("utf-8")
        return self.request("POST", "/payments", body, **kw)

    def get_payment(self, payment_id: str, **kw):
        return self.request("GET", "/payments/" + payment_id, **kw)
