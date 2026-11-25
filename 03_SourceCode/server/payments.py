"""Nghiệp vụ mô phỏng: tạo và tra cứu giao dịch (lưu trong bộ nhớ)."""
import json
import re
import threading
import uuid
from typing import Optional, Tuple

ACCOUNT_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
PAYMENT_ID_RE = re.compile(r"^pay_[0-9a-f]{32}$")
CURRENCIES = frozenset({"VND", "USD"})
MAX_AMOUNT = 1_000_000_000
_FIELDS = frozenset({"from", "to", "amount", "currency"})


def parse_payment(body: bytes) -> Optional[dict]:
    """Kiểm tra body JSON của POST /payments. Trả về dict sạch, hoặc None nếu sai.

    Chỉ nhận đúng 4 trường; amount là số nguyên dương (bool không hợp lệ).
    """
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(data, dict) or set(data) != _FIELDS:
        return None
    src, dst, amount, currency = data["from"], data["to"], data["amount"], data["currency"]
    if not (isinstance(src, str) and ACCOUNT_RE.match(src)):
        return None
    if not (isinstance(dst, str) and ACCOUNT_RE.match(dst)):
        return None
    if isinstance(amount, bool) or not isinstance(amount, int) or not 0 < amount <= MAX_AMOUNT:
        return None
    if currency not in CURRENCIES:
        return None
    return {"from": src, "to": dst, "amount": amount, "currency": currency}


class PaymentStore:
    """Kho giao dịch an toàn đa luồng. Mỗi giao dịch gắn với key_id của client tạo ra nó."""

    def __init__(self):
        self._lock = threading.Lock()
        self._items = {}

    def create(self, key_id: str, payment: dict) -> dict:
        record = dict(payment, payment_id="pay_" + uuid.uuid4().hex, status="created")
        with self._lock:
            self._items[record["payment_id"]] = (key_id, record)
        return dict(record)

    def get(self, key_id: str, payment_id: str) -> Optional[dict]:
        """Chỉ trả giao dịch do chính key_id này tạo; ngược lại coi như không tồn tại."""
        with self._lock:
            entry = self._items.get(payment_id)
        if entry is None or entry[0] != key_id:
            return None
        return dict(entry[1])
