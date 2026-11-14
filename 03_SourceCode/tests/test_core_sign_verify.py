"""Test đơn vị cho ký và xác minh (Issue #7). Dùng đồng hồ giả để test xác định."""
import pytest

from fakes import BrokenNonceStore, InMemoryKeyStore, InMemoryNonceStore
from hmacauth import (
    DEFAULT_WINDOW, HEADER_KEY_ID, HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP,
    HEADER_VERSION, Reason, Request, generate_key, sign_request, verify_request,
)

NOW = 1_700_000_000
BODY = b'{"from":"A","to":"B","amount":100,"currency":"VND"}'


class Env:
    def __init__(self):
        self.clock = [NOW]
        self.keys = InMemoryKeyStore()
        self.nonces = InMemoryNonceStore(clock=lambda: self.clock[0])
        self.key_a = generate_key()
        self.key_b = generate_key()
        self.keys.add("client-a", self.key_a)
        self.keys.add("client-b", self.key_b)

    def signed(self, key_id="client-a", key=None, method="POST", target="/payments?b=2&a=1",
               body=BODY, **kw):
        key = key if key is not None else self.key_a
        headers = sign_request(key_id, key, method, target, body, **kw)
        return Request(method, target, headers, body)

    def verify(self, req, now=None, window=DEFAULT_WINDOW, nonces=None):
        return verify_request(req, self.keys, nonces or self.nonces,
                              NOW if now is None else now, window)


def with_header(req, **changes):
    h = dict(req.headers)
    for name, value in changes.items():
        key = {"ver": HEADER_VERSION, "kid": HEADER_KEY_ID, "ts": HEADER_TIMESTAMP,
               "nonce": HEADER_NONCE, "sig": HEADER_SIGNATURE}[name]
        if value is None:
            h.pop(key)
        else:
            h[key] = value
    return Request(req.method, req.target, h, req.body)


def test_request_hop_le_duoc_chap_nhan():
    e = Env()
    r = e.verify(e.signed(timestamp=NOW))
    assert r.ok and r.reason == Reason.OK and r.key_id == "client-a"


def test_ten_header_khong_phan_biet_hoa_thuong():
    e = Env()
    req = e.signed(timestamp=NOW)
    lowered = Request(req.method, req.target, {k.lower(): v for k, v in req.headers.items()}, req.body)
    assert e.verify(lowered).ok


def test_sua_body_bi_tu_choi():
    e = Env()
    req = e.signed(timestamp=NOW)
    r = e.verify(Request(req.method, req.target, req.headers, req.body.replace(b"100", b"999")))
    assert not r.ok and r.reason == Reason.BAD_SIGNATURE


def test_sua_path_method_query_bi_tu_choi():
    e = Env()
    req = e.signed(timestamp=NOW)
    for tampered in (
        Request(req.method, "/payments/1?b=2&a=1", req.headers, req.body),
        Request("PUT", req.target, req.headers, req.body),
        Request(req.method, "/payments?b=2&a=2", req.headers, req.body),
        Request(req.method, "/payments?b=2&a=1&c=3", req.headers, req.body),
    ):
        assert e.verify(tampered).reason == Reason.BAD_SIGNATURE


def test_thu_tu_query_khac_nhau_van_hop_le():
    e = Env()
    req = e.signed(target="/payments?b=2&a=1", timestamp=NOW)
    swapped = Request(req.method, "/payments?a=1&b=2", req.headers, req.body)
    assert e.verify(swapped).ok


def test_replay_bi_chan():
    e = Env()
    req = e.signed(timestamp=NOW)
    assert e.verify(req).ok
    again = e.verify(req)
    assert not again.ok and again.reason == Reason.REPLAY


def test_nonce_chi_duoc_ghi_sau_khi_chu_ky_dung():
    e = Env()
    req = e.signed(timestamp=NOW)
    bad = Request(req.method, req.target, req.headers, b"khac")
    assert e.verify(bad).reason == Reason.BAD_SIGNATURE
    assert len(e.nonces) == 0                       # nonce chưa bị tiêu thụ
    assert e.verify(req).ok                         # request thật vẫn dùng được


def test_nonce_het_han_sau_2W_thi_duoc_nhan_lai_o_tang_nonce_store():
    """Nonce store quên nonce sau 2W; timestamp đã quá cửa sổ nên vẫn bị chặn."""
    e = Env()
    req = e.signed(timestamp=NOW)
    assert e.verify(req).ok
    e.clock[0] = NOW + 2 * DEFAULT_WINDOW + 1
    late = e.verify(req, now=NOW + 2 * DEFAULT_WINDOW + 1)
    assert late.reason == Reason.TIMESTAMP_OUT_OF_WINDOW


def test_cua_so_thoi_gian_bien():
    e = Env()
    assert e.verify(e.signed(timestamp=NOW - DEFAULT_WINDOW)).ok            # đúng biên
    assert e.verify(e.signed(timestamp=NOW + DEFAULT_WINDOW)).ok
    old = e.verify(e.signed(timestamp=NOW - DEFAULT_WINDOW - 1))
    future = e.verify(e.signed(timestamp=NOW + DEFAULT_WINDOW + 1))
    assert old.reason == Reason.TIMESTAMP_OUT_OF_WINDOW
    assert future.reason == Reason.TIMESTAMP_OUT_OF_WINDOW


def test_cua_so_cau_hinh_duoc():
    e = Env()
    req = e.signed(timestamp=NOW - 200)
    assert e.verify(req, window=60).reason == Reason.TIMESTAMP_OUT_OF_WINDOW
    assert e.verify(req, window=300).ok


def test_sua_timestamp_trong_header_lam_hong_chu_ky():
    e = Env()
    req = with_header(e.signed(timestamp=NOW), ts=str(NOW + 1))
    assert e.verify(req).reason == Reason.BAD_SIGNATURE


def test_key_id_la_va_key_bi_thu_hoi():
    e = Env()
    ghost = e.signed(key_id="ghost", key=generate_key(), timestamp=NOW)
    assert e.verify(ghost).reason == Reason.UNKNOWN_KEY
    e.keys.revoke("client-b")
    revoked = e.signed(key_id="client-b", key=e.key_b, timestamp=NOW)
    assert e.verify(revoked).reason == Reason.REVOKED_KEY


def test_ky_bang_khoa_a_nhung_khai_key_id_b():
    e = Env()
    req = with_header(e.signed(timestamp=NOW), kid="client-b")
    assert e.verify(req).reason == Reason.BAD_SIGNATURE


def test_cung_nonce_nhung_khac_client_deu_hop_le():
    e = Env()
    n = "aa" * 16
    assert e.verify(e.signed(key_id="client-a", key=e.key_a, timestamp=NOW, nonce=n)).ok
    assert e.verify(e.signed(key_id="client-b", key=e.key_b, timestamp=NOW, nonce=n)).ok


def test_header_thieu_hoac_sai_dinh_dang():
    e = Env()
    base = e.signed(timestamp=NOW)
    for field in ("ver", "kid", "ts", "nonce", "sig"):
        assert e.verify(with_header(base, **{field: None})).reason == Reason.MALFORMED_HEADER
    sig = base.headers[HEADER_SIGNATURE]
    for bad_sig in (sig[:-2], sig.upper(), sig + "00", "z" * 64, ""):
        assert e.verify(with_header(base, sig=bad_sig)).reason == Reason.MALFORMED_HEADER
    assert e.verify(with_header(base, nonce="short")).reason == Reason.MALFORMED_HEADER
    assert e.verify(with_header(base, ts="abc")).reason == Reason.MALFORMED_HEADER
    assert e.verify(with_header(base, kid="a b")).reason == Reason.MALFORMED_HEADER
    assert e.verify(with_header(base, ver="2")).reason == Reason.UNSUPPORTED_VERSION


def test_ranh_gioi_mo_ho_path_body_khong_the_gia_mao():
    e = Env()
    req = e.signed(method="POST", target="/a", body=b"b", timestamp=NOW)
    forged = Request("POST", "/ab", req.headers, b"")
    assert e.verify(forged).reason == Reason.BAD_SIGNATURE


def test_fail_closed_khi_nonce_store_hong():
    e = Env()
    r = e.verify(e.signed(timestamp=NOW), nonces=BrokenNonceStore())
    assert not r.ok and r.reason == Reason.INTERNAL_ERROR


def test_fail_closed_khi_khoa_trong_store_qua_ngan():
    e = Env()
    e.keys.add("weak", b"short")
    req = Request("POST", "/p", {
        HEADER_VERSION: "1", HEADER_KEY_ID: "weak", HEADER_TIMESTAMP: str(NOW),
        HEADER_NONCE: "ab" * 16, HEADER_SIGNATURE: "0" * 64}, b"")
    assert e.verify(req).reason == Reason.KEY_INVALID


def test_fail_closed_khi_dau_vao_la_rac():
    e = Env()
    assert not verify_request(Request("POST", "/p", None, b""), e.keys, e.nonces, NOW).ok
    assert not verify_request(Request("POST", "khong-bat-dau-bang-slash",
                                      e.signed(timestamp=NOW).headers, b""),
                              e.keys, e.nonces, NOW).ok


def test_ky_bang_khoa_ngan_bi_tu_choi():
    with pytest.raises(ValueError):
        sign_request("client-a", b"short", "GET", "/p")


def test_nonce_tu_sinh_khong_trung_nhau():
    seen = {sign_request("client-a", generate_key(), "GET", "/p")[HEADER_NONCE] for _ in range(1000)}
    assert len(seen) == 1000
