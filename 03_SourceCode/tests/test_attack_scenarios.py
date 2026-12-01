"""Chạy từng kịch bản tấn công (attacks/scenarios.py) như một test pytest.

Cùng một nguồn với `python -m attacks.simulate`, nên số liệu demo và số liệu test luôn khớp.
Mỗi test dựng hệ thống thật (server Flask + KeyStore + NonceStore thật, đồng hồ giả).
"""
import pytest

from attacks.scenarios import SCENARIOS, WINDOW, Env, load_data, pay_body, run_scenario
from hmacauth import Reason


@pytest.mark.parametrize("sc", SCENARIOS, ids=lambda s: "%s-%s" % (s.id, s.slug))
def test_kich_ban_tan_cong(sc):
    checks = run_scenario(sc)
    assert checks, "kich ban khong ghi nhan kiem tra nao"
    lech = ["%s: mong doi %s, thuc te %s" % (c.label, c.expected, c.actual) for c in checks if not c.ok]
    assert not lech, "\n" + "\n".join(lech)


def test_co_it_nhat_12_kich_ban_va_id_khong_trung():
    ids = [s.id for s in SCENARIOS]
    assert len(ids) >= 12 and len(set(ids)) == len(ids)


_SKEW = load_data("skew_cases.json")


@pytest.mark.parametrize("case", _SKEW["cases"], ids=lambda c: c["name"])
def test_bang_lech_dong_ho_va_tre_mang(case):
    """Server chỉ thấy d = network_delay - client_clock_offset, chấp nhận khi |d| <= W."""
    assert _SKEW["window"] == WINDOW
    d = case["network_delay"] - case["client_clock_offset"]
    assert (abs(d) <= WINDOW) == case["accepted"], "du lieu bang khong khop cong thuc"
    with Env() as env:
        h = env.sign("alice", "POST", "/payments", pay_body(), ts=env.clock() + case["client_clock_offset"])
        env.clock.advance(case["network_delay"])
        res = env.raw("POST", "/payments", pay_body(), h)
    if case["accepted"]:
        assert res.status == 201
    else:
        assert (res.status, res.reason) == (401, Reason.TIMESTAMP_OUT_OF_WINDOW)


def test_cua_so_cau_hinh_duoc_qua_tham_so():
    """W = 30: lech 31 giay bi tu choi, lech 30 giay duoc chap nhan; W khong bi viet cung."""
    with Env(window=30) as env:
        ok = env.call("alice", "POST", "/payments", pay_body(), ts=env.clock() - 30)
        bad = env.call("alice", "POST", "/payments", pay_body(), ts=env.clock() - 31)
    assert ok.status == 201
    assert (bad.status, bad.reason) == (401, Reason.TIMESTAMP_OUT_OF_WINDOW)


def test_ttl_nonce_bang_2W_ke_ca_khi_doi_W():
    """Nonce vẫn bị nhớ ở mốc W+1 và bị quên sau 2W (TTL = 2W), với W = 30."""
    with Env(window=30) as env:
        h = env.sign("alice", "POST", "/payments", pay_body())
        assert env.raw("POST", "/payments", pay_body(), h).status == 201
        env.clock.advance(31)
        assert env.nonces.count("alice") == 1
        env.clock.advance(30)           # tổng 61 > 2W = 60
        assert env.nonces.count("alice") == 0
