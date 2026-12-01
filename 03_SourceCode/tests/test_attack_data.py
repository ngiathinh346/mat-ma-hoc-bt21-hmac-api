"""Dữ liệu test trong 05_TestData/sample_payments.json: server nhận đúng và từ chối đúng.

Body sai ràng buộc chỉ bị từ chối 400 SAU khi đã xác thực thành công (chữ ký hợp lệ);
nếu chưa xác thực thì luôn là 401 chung.
"""
import json

import pytest

from attacks.scenarios import Env, load_data
from hmacauth import Reason

_DATA = load_data("sample_payments.json")


@pytest.fixture
def env():
    with Env() as e:
        yield e


@pytest.mark.parametrize("payment", _DATA["valid"], ids=lambda p: "%s->%s:%s" % (p["from"], p["to"], p["amount"]))
def test_giao_dich_hop_le_duoc_tao(env, payment):
    body = json.dumps(payment, separators=(",", ":")).encode()
    res = env.call("alice", "POST", "/payments", body)
    assert res.status == 201
    created = res.json()
    assert created["status"] == "created" and created["amount"] == payment["amount"]
    assert env.call("alice", "GET", "/payments/" + created["payment_id"]).status == 200


@pytest.mark.parametrize("case", _DATA["invalid"], ids=lambda c: c["name"])
def test_giao_dich_sai_bi_tu_choi_400_sau_xac_thuc(env, case):
    body = case["raw"].encode("utf-8")
    assert env.call("alice", "POST", "/payments", body).status == 400


def test_body_sai_ma_khong_xac_thuc_thi_la_401_khong_phai_400(env):
    """Không có chữ ký thì không biết body sai hay đúng: tránh lộ quy tắc nghiệp vụ."""
    res = env.raw("POST", "/payments", b"day khong phai json")
    assert (res.status, res.reason) == (401, Reason.MALFORMED_HEADER)
