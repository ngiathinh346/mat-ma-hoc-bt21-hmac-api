import json

import pytest

from server.payments import PaymentStore, parse_payment

GOOD = {"from": "acc-1", "to": "acc_2", "amount": 100, "currency": "VND"}


def body(obj):
    return json.dumps(obj).encode()


def test_parse_valid():
    assert parse_payment(body(GOOD)) == GOOD


@pytest.mark.parametrize("mutate", [
    lambda d: d.pop("to"),
    lambda d: d.update(extra=1),
    lambda d: d.update(amount=0),
    lambda d: d.update(amount=-5),
    lambda d: d.update(amount=True),
    lambda d: d.update(amount=1.5),
    lambda d: d.update(amount="100"),
    lambda d: d.update(amount=10**9 + 1),
    lambda d: d.update(currency="EUR"),
    lambda d: d.update(**{"from": "a b"}),
    lambda d: d.update(to="x" * 33),
    lambda d: d.update(to=5),
])
def test_parse_rejects_invalid(mutate):
    d = dict(GOOD)
    mutate(d)
    assert parse_payment(body(d)) is None


@pytest.mark.parametrize("raw", [b"", b"not json", b"[1]", b"\xff\xfe", b"null"])
def test_parse_rejects_garbage(raw):
    assert parse_payment(raw) is None


def test_store_create_and_get():
    s = PaymentStore()
    rec = s.create("client-a", GOOD)
    assert rec["payment_id"].startswith("pay_") and rec["status"] == "created"
    assert s.get("client-a", rec["payment_id"]) == rec


def test_store_isolated_per_key_id():
    s = PaymentStore()
    rec = s.create("client-a", GOOD)
    assert s.get("client-b", rec["payment_id"]) is None
    assert s.get("client-a", "pay_unknown") is None
