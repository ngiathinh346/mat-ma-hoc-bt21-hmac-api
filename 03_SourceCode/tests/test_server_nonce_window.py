import json
import threading

import pytest
from werkzeug.serving import make_server

from client.clock import SyncedClock, offset_from_date_header
from client.client import ApiClient
from hmacauth import Reason, Request, sign_request, verify_request
from server.app import create_app
from server.key_store import InMemoryKeyStore
from server.nonce_store import NonceStore, NonceStoreFull

KEY = bytes(range(32))
NOW = 1_700_000_000
W = 60


class Clock:
    def __init__(self, t=NOW):
        self.t = t

    def __call__(self):
        return self.t


# --- NonceStore ---------------------------------------------------------------
def test_new_then_replay():
    s = NonceStore(clock=Clock())
    assert s.check_and_add("a", "n1", 120) is True
    assert s.check_and_add("a", "n1", 120) is False


def test_nonce_separated_per_key_id():
    s = NonceStore(clock=Clock())
    assert s.check_and_add("a", "n1", 120)
    assert s.check_and_add("b", "n1", 120)          # cùng nonce, khác key_id: không đụng nhau
    assert not s.check_and_add("b", "n1", 120)


def test_ttl_expiry_boundary_and_cleanup():
    c = Clock()
    s = NonceStore(clock=c)
    s.check_and_add("a", "n1", 120)
    c.t += 119.9
    assert s.check_and_add("a", "n1", 120) is False   # còn hạn
    c.t += 0.1                                        # đúng 120s: còn hiệu lực đến hết mốc
    assert s.check_and_add("a", "n1", 120) is False
    c.t += 0.001                                      # quá mốc: hết hạn
    assert len(s) == 0                                # đã tự xóa
    assert s.check_and_add("a", "n1", 120) is True


def test_expired_records_are_freed_not_leaked():
    c = Clock()
    s = NonceStore(clock=c)
    for i in range(1000):
        s.check_and_add("a", "n%d" % i, 10)
    c.t += 11
    s.check_and_add("b", "x", 10)
    assert len(s) == 1 and s.count("a") == 0
    assert "a" not in s._seen and len(s._heap) == 1


def test_per_key_capacity_fail_closed():
    s = NonceStore(clock=Clock(), max_per_key=3)
    for i in range(3):
        assert s.check_and_add("a", "n%d" % i, 100)
    with pytest.raises(NonceStoreFull):
        s.check_and_add("a", "n9", 100)
    assert s.check_and_add("b", "n9", 100)           # key_id khác không bị ảnh hưởng


def test_rejects_non_positive_ttl():
    with pytest.raises(ValueError):
        NonceStore().check_and_add("a", "n", 0)


def test_atomic_under_concurrency():
    s = NonceStore()
    wins = []
    barrier = threading.Barrier(32)

    def worker():
        barrier.wait()
        wins.append(s.check_and_add("a", "same", 120))

    threads = [threading.Thread(target=worker) for _ in range(32)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert wins.count(True) == 1


# --- cửa sổ thời gian + thứ tự ghi nonce, qua verify_request -----------------------
@pytest.fixture
def env():
    keys = InMemoryKeyStore()
    keys.add("client-a", KEY)
    return keys, NonceStore(clock=Clock())


def make(ts, nonce="aa" * 16, key=KEY, body=b""):
    h = sign_request("client-a", key, "POST", "/payments", body, timestamp=ts, nonce=nonce)
    return Request("POST", "/payments", h, body)


@pytest.mark.parametrize("delta,ok", [(0, True), (W, True), (-W, True), (W + 1, False), (-(W + 1), False)])
def test_window_is_inclusive_plus_minus_w(env, delta, ok):
    keys, nonces = env
    r = verify_request(make(NOW + delta), keys, nonces, NOW, W)
    assert r.ok is ok
    if not ok:
        assert r.reason == Reason.TIMESTAMP_OUT_OF_WINDOW


def test_nonce_not_recorded_when_signature_bad_or_out_of_window(env):
    keys, nonces = env
    assert verify_request(make(NOW, key=bytes(range(1, 33))), keys, nonces, NOW, W).reason == Reason.BAD_SIGNATURE
    assert verify_request(make(NOW - 500), keys, nonces, NOW, W).reason == Reason.TIMESTAMP_OUT_OF_WINDOW
    assert len(nonces) == 0                           # kẻ tấn công không làm đầy được store
    assert verify_request(make(NOW), keys, nonces, NOW, W).ok       # nonce đó vẫn dùng được
    assert len(nonces) == 1


def test_nonce_ttl_is_2w_and_covers_whole_acceptance_range():
    """Request ký lúc t, chấp nhận sớm nhất ở t-W; nonce phải còn sống đến t+W."""
    keys = InMemoryKeyStore()
    keys.add("client-a", KEY)
    c = Clock(NOW - W)
    nonces = NonceStore(clock=c)
    req = make(NOW)
    assert verify_request(req, keys, nonces, c(), W).ok           # chấp nhận sớm nhất
    c.t = NOW + W                                                 # muộn nhất vẫn trong cửa sổ
    assert verify_request(req, keys, nonces, c(), W).reason == Reason.REPLAY
    c.t = NOW + W + 1                                             # ngoài cửa sổ: chặn bởi timestamp
    assert verify_request(req, keys, nonces, c(), W).reason == Reason.TIMESTAMP_OUT_OF_WINDOW


def test_app_default_nonce_store_blocks_replay():
    keys = InMemoryKeyStore()
    keys.add("client-a", KEY)
    http = create_app(keys, clock=lambda: NOW).test_client()
    h = sign_request("client-a", KEY, "GET", "/payments/x", timestamp=NOW)
    assert http.get("/payments/x", headers=h).status_code == 404
    assert http.get("/payments/x", headers=h).status_code == 401


# --- sai số đồng hồ -----------------------------------------------------------
def test_offset_from_date_header():
    assert offset_from_date_header("Tue, 14 Nov 2023 22:13:20 GMT", NOW - 100) == 100
    assert offset_from_date_header("rác", NOW) is None
    assert offset_from_date_header(None, NOW) is None


def test_synced_clock_rejects_absurd_offset():
    class R:
        headers = {"Date": "Tue, 14 Nov 2023 22:13:20 GMT"}

    c = SyncedClock(base=lambda: NOW - 10 * 24 * 3600)
    assert c.sync_from_response(R()) is False and c.offset == 0.0


@pytest.fixture
def live():
    keys = InMemoryKeyStore()
    keys.add("client-a", KEY)
    srv = make_server("127.0.0.1", 0, create_app(keys), threaded=True)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield "http://127.0.0.1:%d" % srv.server_port
    srv.shutdown()
    t.join()


def test_client_with_skewed_clock_fails_then_succeeds_after_sync(live):
    import time
    skewed = SyncedClock(base=lambda: time.time() + 3600)         # đồng hồ client nhanh 1 giờ
    c = ApiClient(live, "client-a", KEY, clock=skewed)
    r = c.create_payment("acc-1", "acc-2", 5)
    assert r.status_code == 401                                   # lệch quá W
    assert skewed.sync_from_response(r)                           # 401 vẫn có Date của server
    assert abs(skewed.offset + 3600) < 2
    assert c.create_payment("acc-1", "acc-2", 5).status_code == 201
