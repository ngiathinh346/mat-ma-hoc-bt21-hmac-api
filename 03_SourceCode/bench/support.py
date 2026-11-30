"""Công cụ dùng riêng cho benchmark: đồng hồ giả và các hàm dựng hệ thống thật của nhóm."""
from hmacauth import Request, generate_key, sign_request
from server.key_store import InMemoryKeyStore
from server.nonce_store import NonceStore

T0 = 1_700_000_000          # thời điểm gốc của đồng hồ giả (giây Unix)
KEY_ID = "bench"
# NonceStore thật giới hạn 100.000 nonce mỗi key_id. Benchmark cần nạp nhiều hơn mức đó
# để đo ảnh hưởng của kích thước trạng thái, nên nâng giới hạn (chỉ trong benchmark).
BENCH_MAX_PER_KEY = 10_000_000


class FakeClock:
    """Đồng hồ giả: thời gian chỉ đổi khi gọi advance() hoặc set()."""

    def __init__(self, start=T0):
        self._now = int(start)

    def __call__(self):
        return self._now

    def advance(self, seconds):
        self._now += int(seconds)

    def set(self, value):
        self._now = int(value)


def new_key_store():
    """Key store thật (server.key_store) với một khóa ngẫu nhiên. Trả về (key_store, key)."""
    ks = InMemoryKeyStore()
    key = generate_key()
    ks.add(KEY_ID, key)
    return ks, key


def new_nonce_store(clock):
    """Nonce store thật (server.nonce_store) dùng đồng hồ truyền vào."""
    return NonceStore(clock=clock, max_per_key=BENCH_MAX_PER_KEY)


def make_request(key, body, timestamp, target="/payments"):
    """Tạo request đã ký đúng; nonce sinh mới ở mỗi lần gọi."""
    headers = sign_request(KEY_ID, key, "POST", target, body, timestamp=timestamp)
    return Request("POST", target, headers, body)