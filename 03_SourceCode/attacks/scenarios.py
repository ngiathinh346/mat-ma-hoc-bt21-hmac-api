"""Các kịch bản tấn công dùng chung cho pytest và attacks/simulate.py (vai trò 3).

Mỗi kịch bản chạy trên HỆ THỐNG THẬT của nhóm: server Flask (server.app) với
KeyStore và NonceStore thật, nhận request qua HTTP thật (127.0.0.1, cổng ngẫu nhiên).
Đồng hồ của server là đồng hồ giả, nên không cần sleep: "đợi 2 phút" chỉ là advance(120).

Lý do chi tiết của từng lần từ chối (Reason) không bao giờ có trong phản hồi cho client,
nên được đọc lại từ log nội bộ của server (logger "hmacserver").
"""
import json
import logging
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional

import requests
from werkzeug.serving import make_server

from hmacauth import (
    HEADER_KEY_ID, HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP, HEADER_VERSION,
    Reason, generate_key, generate_nonce, sign_request,
)
from server.app import create_app
from server.key_store import InMemoryKeyStore
from server.nonce_store import NonceStore

T0 = 1_700_000_000
WINDOW = 60
DATA_DIR = Path(__file__).resolve().parents[2] / "05_TestData"
ALL_HEADERS = (HEADER_VERSION, HEADER_KEY_ID, HEADER_TIMESTAMP, HEADER_NONCE, HEADER_SIGNATURE)
ID_A = "pay_" + "a" * 32
ID_B = "pay_" + "b" * 32


def load_data(name: str):
    with open(DATA_DIR / name, "r", encoding="utf-8") as f:
        return json.load(f)


def pay_body(amount: int = 150000, src: str = "acc-1", dst: str = "acc-2", currency: str = "VND") -> bytes:
    return json.dumps({"from": src, "to": dst, "amount": amount, "currency": currency},
                      separators=(",", ":")).encode("utf-8")


class FakeClock:
    """Đồng hồ giả: chỉ đổi khi gọi advance()."""

    def __init__(self, start: int = T0):
        self._now = int(start)

    def __call__(self) -> int:
        return self._now

    def advance(self, seconds: int) -> None:
        self._now += int(seconds)


class _ReasonCatcher(logging.Handler):
    """Bắt lý do từ chối trong log của server (đối số đầu của dòng 'auth_failed')."""

    def __init__(self):
        super().__init__(level=logging.WARNING)
        self.last: Optional[str] = None

    def emit(self, record):
        if record.msg.startswith("auth_failed") and record.args:
            self.last = record.args[0]


@dataclass
class Result:
    status: int
    body: bytes
    content_type: Optional[str]
    reason: Optional[str]          # None nếu server không ghi 'auth_failed'

    def json(self):
        return json.loads(self.body.decode("utf-8"))

    def snapshot(self):
        return (self.status, self.body, self.content_type)


@dataclass
class Check:
    label: str
    expected: str
    actual: str
    ok: bool


def _fmt(status, reason) -> str:
    return "%s" % status + (" (log: %s)" % reason if reason else "")


class Env:
    """Một hệ thống thật, mới tinh cho mỗi kịch bản (nonce store, khóa, đồng hồ riêng)."""

    def __init__(self, window: int = WINDOW):
        self.window = window
        self.clock = FakeClock(T0)
        self.keys = InMemoryKeyStore()
        self.secret: Dict[str, bytes] = {}
        for kid in ("alice", "bob"):
            self.secret[kid] = generate_key()
            self.keys.add(kid, self.secret[kid])
        self.nonces = NonceStore(clock=self.clock)
        app = create_app(self.keys, self.nonces, window=window, clock=self.clock)
        self._server = make_server("127.0.0.1", 0, app, threaded=True)
        self.base = "http://127.0.0.1:%d" % self._server.server_port
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self._thread.start()
        self._session = requests.Session()
        self._catcher = _ReasonCatcher()
        self._logger = logging.getLogger("hmacserver")
        self._old_level = self._logger.level
        self._logger.addHandler(self._catcher)
        self._logger.setLevel(logging.WARNING)
        self._werkzeug = logging.getLogger("werkzeug")        # tắt dòng log truy cập cho gọn khi demo
        self._werkzeug_level = self._werkzeug.level
        self._werkzeug.setLevel(logging.ERROR)
        self.checks: List[Check] = []

    # --- vòng đời -----------------------------------------------------------
    def close(self) -> None:
        self._logger.removeHandler(self._catcher)
        self._logger.setLevel(self._old_level)
        self._werkzeug.setLevel(self._werkzeug_level)
        self._session.close()
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # --- gửi request --------------------------------------------------------
    def sign(self, key_id: str, method: str, path: str, body: bytes = b"", *,
             ts: Optional[int] = None, nonce: Optional[str] = None,
             key: Optional[bytes] = None) -> Dict[str, str]:
        """Client hợp lệ ký request. `ts` mặc định là giờ hiện tại của server (đồng bộ)."""
        return sign_request(key_id, key if key is not None else self.secret[key_id],
                            method, path, body,
                            timestamp=self.clock() if ts is None else ts, nonce=nonce)

    def raw(self, method: str, path: str, body: bytes = b"",
            headers: Optional[Dict[str, str]] = None) -> Result:
        """Gửi nguyên văn, không ký thêm. Kẻ tấn công dùng hàm này với header đã sửa."""
        self._catcher.last = None
        hdrs = dict(headers or {})
        if body:
            hdrs.setdefault("Content-Type", "application/json")
        r = self._session.request(method, self.base + path, headers=hdrs,
                                  data=body or None, timeout=5)
        return Result(r.status_code, r.content, r.headers.get("Content-Type"), self._catcher.last)

    def call(self, key_id: str, method: str, path: str, body: bytes = b"", **kw) -> Result:
        """Ký rồi gửi, như client trung thực."""
        return self.raw(method, path, body, self.sign(key_id, method, path, body, **kw))

    @staticmethod
    def mutate(headers: Dict[str, str], **changes) -> Dict[str, str]:
        """Trả bản sao header với một số header bị sửa; giá trị None nghĩa là xóa header."""
        h = dict(headers)
        for name, value in changes.items():
            name = name.replace("_", "-")
            if value is None:
                h.pop(name)
            else:
                h[name] = value
        return h

    # --- ghi nhận kết quả ---------------------------------------------------
    def check(self, label: str, res: Result, status: int, reason: Optional[str] = None) -> Result:
        ok = res.status == status and res.reason == reason
        self.checks.append(Check(label, _fmt(status, reason), _fmt(res.status, res.reason), ok))
        return res

    def check_equal(self, label: str, expected, actual) -> None:
        self.checks.append(Check(label, str(expected), str(actual), expected == actual))


# =============================================================================
# Các kịch bản
# =============================================================================
@dataclass
class Scenario:
    id: str
    slug: str
    title: str          # tiêu đề (không dấu để in ra console Windows không bị lỗi font)
    attack: str         # kẻ tấn công làm gì
    run: Callable[[Env], None]


def s01_hop_le(env: Env):
    r = env.check("tao giao dich", env.call("alice", "POST", "/payments", pay_body()), 201)
    pid = r.json()["payment_id"]
    env.check("doc lai giao dich cua minh", env.call("alice", "GET", "/payments/" + pid), 200)


def s02_sua_body(env: Env):
    h = env.sign("alice", "POST", "/payments", pay_body(150000))
    env.check("doi so tien 150000 -> 15000000", env.raw("POST", "/payments", pay_body(15_000_000), h),
              401, Reason.BAD_SIGNATURE)
    env.check("doi tai khoan nhan", env.raw("POST", "/payments", pay_body(150000, dst="acc-evil"), h),
              401, Reason.BAD_SIGNATURE)


def s03_sua_path(env: Env):
    h = env.sign("alice", "GET", "/payments/" + ID_A)
    env.check("giu chu ky, doi id giao dich", env.raw("GET", "/payments/" + ID_B, headers=h),
              401, Reason.BAD_SIGNATURE)


def s04_sua_method(env: Env):
    h = env.sign("alice", "GET", "/payments/" + ID_A)
    env.check("chu ky cua GET, gui bang DELETE", env.raw("DELETE", "/payments/" + ID_A, headers=h),
              401, Reason.BAD_SIGNATURE)


def s05_sua_query(env: Env):
    h = env.sign("alice", "GET", "/payments/" + ID_A + "?currency=VND")
    env.check("doi tham so query", env.raw("GET", "/payments/" + ID_A + "?currency=USD", headers=h),
              401, Reason.BAD_SIGNATURE)
    env.check("them tham so query", env.raw("GET", "/payments/" + ID_A + "?currency=VND&admin=1", headers=h),
              401, Reason.BAD_SIGNATURE)


def s06_replay(env: Env):
    h = env.sign("alice", "POST", "/payments", pay_body())
    env.check("lan 1 (hop le)", env.raw("POST", "/payments", pay_body(), h), 201)
    env.check("lan 2 (phat lai)", env.raw("POST", "/payments", pay_body(), h), 401, Reason.REPLAY)
    env.clock.advance(30)
    env.check("lan 3 (sau 30 giay)", env.raw("POST", "/payments", pay_body(), h), 401, Reason.REPLAY)


def s07_timestamp_cu(env: Env):
    env.check("timestamp cu 61 giay", env.call("alice", "POST", "/payments", pay_body(), ts=T0 - 61),
              401, Reason.TIMESTAMP_OUT_OF_WINDOW)
    env.check("timestamp cu 1 gio", env.call("alice", "POST", "/payments", pay_body(), ts=T0 - 3600),
              401, Reason.TIMESTAMP_OUT_OF_WINDOW)


def s08_timestamp_tuong_lai(env: Env):
    env.check("timestamp tuong lai +61 giay", env.call("alice", "POST", "/payments", pay_body(), ts=T0 + 61),
              401, Reason.TIMESTAMP_OUT_OF_WINDOW)
    env.check("timestamp tuong lai +1 gio", env.call("alice", "POST", "/payments", pay_body(), ts=T0 + 3600),
              401, Reason.TIMESTAMP_OUT_OF_WINDOW)


def s09_bien_cua_so(env: Env):
    for ts, ok in ((T0 - WINDOW, True), (T0 + WINDOW, True), (T0 - WINDOW - 1, False), (T0 + WINDOW + 1, False)):
        label = "lech %+d giay" % (ts - T0)
        if ok:
            env.check(label, env.call("alice", "POST", "/payments", pay_body(), ts=ts), 201)
        else:
            env.check(label, env.call("alice", "POST", "/payments", pay_body(), ts=ts),
                      401, Reason.TIMESTAMP_OUT_OF_WINDOW)


def s10_tre_mang(env: Env):
    h1 = env.sign("alice", "POST", "/payments", pay_body(1))
    h2 = env.sign("alice", "POST", "/payments", pay_body(2))
    env.clock.advance(WINDOW)
    env.check("request toi sau dung 60 giay", env.raw("POST", "/payments", pay_body(1), h1), 201)
    env.clock.advance(1)
    env.check("request toi sau 61 giay", env.raw("POST", "/payments", pay_body(2), h2),
              401, Reason.TIMESTAMP_OUT_OF_WINDOW)


def s11_lech_dong_ho_cong_don(env: Env):
    # Mỗi dòng dùng một request mới; server chỉ thấy d = network_delay - client_clock_offset.
    for case in load_data("skew_cases.json")["cases"]:
        body = pay_body(100)
        h = env.sign("alice", "POST", "/payments", body, ts=env.clock() + case["client_clock_offset"])
        env.clock.advance(case["network_delay"])
        res = env.raw("POST", "/payments", body, h)
        if case["accepted"]:
            env.check(case["name"], res, 201)
        else:
            env.check(case["name"], res, 401, Reason.TIMESTAMP_OUT_OF_WINDOW)
        env.clock.advance(-case["network_delay"])          # trả đồng hồ về chỗ cũ
        # (FakeClock cho phép lùi để các dòng độc lập nhau)


def s12_key_id_la(env: Env):
    env.check("key_id khong ton tai", env.call("mallory", "POST", "/payments", pay_body(), key=generate_key()),
              401, Reason.UNKNOWN_KEY)


def s13_khoa_thu_hoi(env: Env):
    env.check("bob truoc khi bi thu hoi", env.call("bob", "POST", "/payments", pay_body()), 201)
    env.keys.revoke("bob")                                   # thu hồi khi server đang chạy
    env.check("bob sau khi bi thu hoi", env.call("bob", "POST", "/payments", pay_body()),
              401, Reason.REVOKED_KEY)
    env.check("alice khong bi anh huong", env.call("alice", "POST", "/payments", pay_body()), 201)


def s14_ky_bang_khoa_nguoi_khac(env: Env):
    env.check("ky bang khoa cua alice, khai key_id cua bob",
              env.call("bob", "POST", "/payments", pay_body(), key=env.secret["alice"]),
              401, Reason.BAD_SIGNATURE)
    env.check("doan khoa 32 byte toan so 0",
              env.call("alice", "POST", "/payments", pay_body(), key=b"\x00" * 32),
              401, Reason.BAD_SIGNATURE)


def s15_chu_ky_sai(env: Env):
    h = env.sign("alice", "POST", "/payments", pay_body())
    sig = h[HEADER_SIGNATURE]
    flipped = sig[:-1] + ("0" if sig[-1] != "0" else "1")
    variants = [
        ("cat ngan con 63 ky tu", sig[:-1], Reason.MALFORMED_HEADER),
        ("them 1 ky tu (65)", sig + "0", Reason.MALFORMED_HEADER),
        ("viet HOA", sig.upper(), Reason.MALFORMED_HEADER),
        ("khong phai hex", "z" * 64, Reason.MALFORMED_HEADER),
        ("rong", "", Reason.MALFORMED_HEADER),
        ("dung do dai, sai 1 ky tu", flipped, Reason.BAD_SIGNATURE),
    ]
    for label, value, reason in variants:
        env.check(label, env.raw("POST", "/payments", pay_body(), env.mutate(h, X_Signature=value)),
                  401, reason)


def s16_thieu_header(env: Env):
    h = env.sign("alice", "POST", "/payments", pay_body())
    for name in ALL_HEADERS:
        env.check("thieu %s" % name,
                  env.raw("POST", "/payments", pay_body(), {k: v for k, v in h.items() if k != name}),
                  401, Reason.MALFORMED_HEADER)
    env.check("X-Auth-Version = 2", env.raw("POST", "/payments", pay_body(), env.mutate(h, X_Auth_Version="2")),
              401, Reason.UNSUPPORTED_VERSION)
    env.check("khong co header nao", env.raw("POST", "/payments", pay_body()),
              401, Reason.MALFORMED_HEADER)


def s17_cung_nonce_khac_client(env: Env):
    n = generate_nonce()
    env.check("alice dung nonce N", env.call("alice", "POST", "/payments", pay_body(), nonce=n), 201)
    env.check("bob dung cung nonce N", env.call("bob", "POST", "/payments", pay_body(), nonce=n), 201)
    env.check("alice dung lai nonce N", env.call("alice", "POST", "/payments", pay_body(), nonce=n),
              401, Reason.REPLAY)


def s18_ranh_gioi_mo_ho(env: Env):
    h = env.sign("alice", "GET", "/payments/" + ID_A + "?a=1&b=2")
    env.check("chuyen '&b=2' tu query sang body",
              env.raw("GET", "/payments/" + ID_A + "?a=1", b"&b=2", h), 401, Reason.BAD_SIGNATURE)
    h = env.sign("alice", "GET", "/payments/" + ID_A + "%2Fx")
    env.check("%2F doi thanh '/' that", env.raw("GET", "/payments/" + ID_A + "/x", headers=h),
              401, Reason.BAD_SIGNATURE)
    h = env.sign("alice", "GET", "/payments/" + ID_A + "?x=1")
    env.check("'?' doi thanh %3F (query thanh path)", env.raw("GET", "/payments/" + ID_A + "%3Fx=1", headers=h),
              401, Reason.BAD_SIGNATURE)


def s19_nonce_het_han(env: Env):
    h = env.sign("alice", "POST", "/payments", pay_body())
    env.check("lan 1 (hop le)", env.raw("POST", "/payments", pay_body(), h), 201)
    env.clock.advance(2 * WINDOW + 1)
    env.check("gui lai sau khi nonce het han (2W+1 giay)", env.raw("POST", "/payments", pay_body(), h),
              401, Reason.TIMESTAMP_OUT_OF_WINDOW)
    env.check_equal("nonce store da giai phong ban ghi", 0, env.nonces.count("alice"))


def s20_doc_giao_dich_nguoi_khac(env: Env):
    pid = env.call("alice", "POST", "/payments", pay_body()).json()["payment_id"]
    env.check("alice doc giao dich cua alice", env.call("alice", "GET", "/payments/" + pid), 200)
    env.check("bob doc giao dich cua alice", env.call("bob", "GET", "/payments/" + pid), 404)


def s21_body_qua_lon(env: Env):
    big = b'{"from":"acc-1","pad":"' + b"x" * 20_000 + b'"}'
    env.check("body 20 KB (gioi han 16 KiB)", env.raw("POST", "/payments", big), 413)


def s22_phan_hoi_dong_nhat(env: Env):
    env.keys.revoke("bob")
    h = env.sign("alice", "POST", "/payments", pay_body())
    env.raw("POST", "/payments", pay_body(), h)
    snaps = {
        "key_id la": env.call("mallory", "POST", "/payments", pay_body(), key=generate_key()),
        "khoa thu hoi": env.call("bob", "POST", "/payments", pay_body()),
        "sai chu ky": env.raw("POST", "/payments", pay_body(1), h),
        "replay": env.raw("POST", "/payments", pay_body(), h),
        "qua han": env.call("alice", "POST", "/payments", pay_body(), ts=T0 - 500),
    }
    reasons = {name: r.reason for name, r in snaps.items()}
    env.check_equal("5 nguyen nhan khac nhau, ly do rieng trong log", 5, len(set(reasons.values())))
    env.check_equal("so dang phan hoi khac nhau ma client thay (status, body, Content-Type)",
                    1, len({r.snapshot() for r in snaps.values()}))


def s23_lam_day_nonce_store(env: Env):
    for _ in range(200):
        h = env.sign("alice", "POST", "/payments", pay_body(), nonce=generate_nonce())
        h[HEADER_SIGNATURE] = generate_nonce() * 2        # chữ ký đúng định dạng nhưng bịa
        res = env.raw("POST", "/payments", pay_body(), h)
        if res.status != 401 or res.reason != Reason.BAD_SIGNATURE:
            env.check("200 request chu ky bia", res, 401, Reason.BAD_SIGNATURE)
            return
    env.check_equal("200 request chu ky bia deu bi tu choi, so nonce da ghi", 0, env.nonces.count("alice"))
    env.check("request hop le van duoc nhan sau do", env.call("alice", "POST", "/payments", pay_body()), 201)


def s24_header_rac(env: Env):
    h = env.sign("alice", "POST", "/payments", pay_body())
    junk = [
        ("X-Key-Id", "a" * 1000), ("X-Key-Id", "../../etc/passwd"), ("X-Key-Id", "alice;drop"),
        ("X-Timestamp", "01700000000"), ("X-Timestamp", "-1"), ("X-Timestamp", "1e9"),
        ("X-Timestamp", "99999999999999999999"), ("X-Timestamp", "0x10"),
        ("X-Nonce", "A" * 32), ("X-Nonce", "a" * 31), ("X-Nonce", "g" * 32),
    ]
    for name, value in junk:
        shown = value if len(value) <= 24 else value[:10] + "...(%d ky tu)" % len(value)
        env.check("%s = %s" % (name, shown),
                  env.raw("POST", "/payments", pay_body(), dict(h, **{name: value})),
                  401, Reason.MALFORMED_HEADER)


def s25_lam_moi_request_cu(env: Env):
    old = env.sign("alice", "POST", "/payments", pay_body(), ts=T0 - 1000)
    env.check("request da bat duoc, qua han 1000 giay", env.raw("POST", "/payments", pay_body(), old),
              401, Reason.TIMESTAMP_OUT_OF_WINDOW)
    env.check("sua X-Timestamp thanh hien tai de qua mat",
              env.raw("POST", "/payments", pay_body(), env.mutate(old, X_Timestamp=str(T0))),
              401, Reason.BAD_SIGNATURE)
    fresh = env.sign("alice", "POST", "/payments", pay_body())
    env.check("request moi hop le (de lay mau)", env.raw("POST", "/payments", pay_body(), fresh), 201)
    env.check("phat lai nhung doi X-Nonce de ne replay",
              env.raw("POST", "/payments", pay_body(), env.mutate(fresh, X_Nonce=generate_nonce())),
              401, Reason.BAD_SIGNATURE)


SCENARIOS: List[Scenario] = [
    Scenario("S01", "hop-le", "Request hop le (doi chung)", "khong tan cong; kiem tra he thong van phuc vu dung", s01_hop_le),
    Scenario("S02", "sua-body", "Sua body (doi so tien, nguoi nhan)", "giu chu ky cu, doi noi dung giao dich", s02_sua_body),
    Scenario("S03", "sua-path", "Sua duong dan", "giu chu ky cu, doi id giao dich trong path", s03_sua_path),
    Scenario("S04", "sua-method", "Sua method", "lay chu ky cua GET gui thanh DELETE", s04_sua_method),
    Scenario("S05", "sua-query", "Sua query", "doi hoac them tham so query", s05_sua_query),
    Scenario("S06", "replay", "Phat lai request (replay)", "gui lai nguyen xi request da duoc chap nhan", s06_replay),
    Scenario("S07", "timestamp-cu", "Timestamp qua cu", "gui request ky tu qua khu xa", s07_timestamp_cu),
    Scenario("S08", "timestamp-tuong-lai", "Timestamp o tuong lai", "gui request ky voi gio o tuong lai", s08_timestamp_tuong_lai),
    Scenario("S09", "bien-cua-so", "Bien cua so thoi gian W = 60s", "thu dung ranh gioi +-W va +-(W+1)", s09_bien_cua_so),
    Scenario("S10", "tre-mang", "Tre mang", "request toi cham dung W va W+1 giay", s10_tre_mang),
    Scenario("S11", "lech-dong-ho", "Lech dong ho cong don voi tre mang", "bang 12 ca trong 05_TestData/skew_cases.json", s11_lech_dong_ho_cong_don),
    Scenario("S12", "key-id-la", "key_id khong ton tai", "dung key_id tu nghi ra", s12_key_id_la),
    Scenario("S13", "khoa-thu-hoi", "Khoa da bi thu hoi", "client bi thu hoi khoa khi server dang chay", s13_khoa_thu_hoi),
    Scenario("S14", "khoa-nguoi-khac", "Ky bang khoa cua nguoi khac", "gia danh bob bang khoa cua alice", s14_ky_bang_khoa_nguoi_khac),
    Scenario("S15", "chu-ky-sai", "Chu ky sai dinh dang hoac sai gia tri", "cat ngan, viet hoa, khong phai hex, sai 1 ky tu", s15_chu_ky_sai),
    Scenario("S16", "thieu-header", "Thieu header xac thuc", "bo tung header, doi version, khong gui gi", s16_thieu_header),
    Scenario("S17", "cung-nonce", "Cung nonce, khac client", "alice va bob trung nonce", s17_cung_nonce_khac_client),
    Scenario("S18", "ranh-gioi-mo-ho", "Ranh gioi mo ho path/query/body", "dich chuyen ky tu giua cac thanh phan sao cho noi lai giong nhau", s18_ranh_gioi_mo_ho),
    Scenario("S19", "nonce-het-han", "Nonce het han roi gui lai", "doi qua 2W de nonce store quen, roi phat lai", s19_nonce_het_han),
    Scenario("S20", "doc-cua-nguoi-khac", "Doc giao dich cua client khac", "bob doan payment_id cua alice", s20_doc_giao_dich_nguoi_khac),
    Scenario("S21", "body-qua-lon", "Body qua lon", "gui body 20 KB de bat server ham tot CPU", s21_body_qua_lon),
    Scenario("S22", "phan-hoi-dong-nhat", "Phan hoi 401 khong lo ly do", "so sanh phan hoi cua 5 nguyen nhan loi khac nhau", s22_phan_hoi_dong_nhat),
    Scenario("S23", "lam-day-nonce", "Lam day nonce store", "200 request chu ky bia voi nonce moi", s23_lam_day_nonce_store),
    Scenario("S24", "header-rac", "Gia tri header rac", "key_id dai/path traversal, timestamp la, nonce sai dinh dang", s24_header_rac),
    Scenario("S25", "lam-moi-request-cu", "Lam moi request cu bat duoc", "sua X-Timestamp hoac X-Nonce cua request da bat", s25_lam_moi_request_cu),
]


def run_scenario(sc: Scenario) -> List[Check]:
    """Chạy một kịch bản trên hệ thống mới; ngoại lệ bất ngờ được ghi thành một Check thất bại."""
    with Env() as env:
        try:
            sc.run(env)
        except Exception as exc:                            # noqa: BLE001 - báo lỗi thay vì dừng cả bộ
            env.checks.append(Check("ngoai le bat ngo", "khong co", "%s: %s" % (type(exc).__name__, exc), False))
        return list(env.checks)
