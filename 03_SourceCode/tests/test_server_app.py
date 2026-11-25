import json
import logging
import threading

import pytest
import requests
from werkzeug.serving import make_server

from client.client import ApiClient
from fakes import InMemoryNonceStore
from hmacauth import PUBLIC_ERROR, sign_request
from server import errors
from server.app import create_app
from server.key_store import InMemoryKeyStore

KEY_A = bytes(range(32))
KEY_B = bytes(range(32, 64))
NOW = 1_700_000_000
PAY = {"from": "acc-1", "to": "acc-2", "amount": 100, "currency": "VND"}
PAY_BODY = json.dumps(PAY, separators=(",", ":")).encode()


@pytest.fixture
def keys():
    s = InMemoryKeyStore()
    s.add("client-a", KEY_A)
    s.add("client-b", KEY_B)
    return s


@pytest.fixture
def app(keys):
    return create_app(keys, InMemoryNonceStore(clock=lambda: NOW), clock=lambda: NOW)


@pytest.fixture
def http(app):
    return app.test_client()


def signed(method, path, body=b"", key_id="client-a", key=KEY_A, **kw):
    kw.setdefault("timestamp", NOW)
    return sign_request(key_id, key, method, path, body, **kw)


def call(http, method, path, body=b"", **kw):
    return http.open(path, method=method, data=body or None,
                     headers=signed(method, path, body, **kw))


# --- đường thành công ---------------------------------------------------------
def test_create_and_get_payment(http):
    r = call(http, "POST", "/payments", PAY_BODY)
    assert r.status_code == 201
    created = r.get_json()
    assert created["status"] == "created" and created["amount"] == 100
    r = call(http, "GET", "/payments/" + created["payment_id"])
    assert r.status_code == 200 and r.get_json() == created


def test_query_string_is_signed(http):
    path = "/payments/pay_" + "0" * 32 + "?b=2&a=1"
    assert call(http, "GET", path).status_code == 404       # qua xác thực, không có giao dịch


# --- mọi lỗi xác thực cho cùng MỘT phản hồi ----------------------------------
def snapshot(r):
    return r.status_code, r.get_data(), r.headers.get("Content-Type")


def test_all_auth_failures_are_indistinguishable(http, keys):
    keys.add("client-c", bytes(range(64, 96)))
    keys.revoke("client-c")
    good = signed("GET", "/payments/x")
    cases = {
        "no_headers": {},
        "bad_version": dict(good, **{"X-Auth-Version": "2"}),
        "unknown_key": signed("GET", "/payments/x", key_id="ghost"),
        "revoked": signed("GET", "/payments/x", key_id="client-c", key=bytes(range(64, 96))),
        "stale": signed("GET", "/payments/x", timestamp=NOW - 61),
        "bad_sig": dict(good, **{"X-Signature": "0" * 64}),
        "wrong_key": signed("GET", "/payments/x", key=KEY_B),
    }
    results = {name: snapshot(http.get("/payments/x", headers=h)) for name, h in cases.items()}
    assert len(set(results.values())) == 1, results
    status, raw, _ = next(iter(results.values()))
    assert status == 401 and json.loads(raw) == PUBLIC_ERROR


def test_tampered_body_rejected(http):
    headers = signed("POST", "/payments", PAY_BODY)
    evil = PAY_BODY.replace(b"100", b"999")
    r = http.post("/payments", data=evil, headers=headers)
    assert r.status_code == 401


def test_unknown_path_requires_auth_first(http):
    assert http.get("/nope").status_code == 401             # không dò được đường dẫn
    assert call(http, "GET", "/nope").status_code == 404
    assert call(http, "DELETE", "/payments").status_code == 405


def test_replay_rejected(http):
    h = signed("POST", "/payments", PAY_BODY, nonce="ab" * 16)
    assert http.post("/payments", data=PAY_BODY, headers=h).status_code == 201
    assert http.post("/payments", data=PAY_BODY, headers=h).status_code == 401


# --- lỗi nghiệp vụ chỉ sau xác thực -------------------------------------------
@pytest.mark.parametrize("body", [b"not json", b"{}", json.dumps(dict(PAY, amount=-1)).encode()])
def test_bad_payload_is_400(http, body):
    r = call(http, "POST", "/payments", body)
    assert r.status_code == 400 and r.get_json() == {"error": "bad_request"}


def test_payload_too_large_is_413_before_auth(http):
    r = http.post("/payments", data=b"x" * (errors.MAX_BODY_BYTES + 1))
    assert r.status_code == 413


def test_payment_not_visible_to_other_client(http):
    pid = call(http, "POST", "/payments", PAY_BODY).get_json()["payment_id"]
    r = call(http, "GET", "/payments/" + pid, key_id="client-b", key=KEY_B)
    assert r.status_code == 404
    assert call(http, "GET", "/payments/" + pid).status_code == 200


def test_revoked_key_rejected_immediately(http, keys):
    assert call(http, "GET", "/payments/x").status_code == 404
    keys.revoke("client-a")
    assert call(http, "GET", "/payments/x").status_code == 401


# --- log an toàn --------------------------------------------------------------
def test_log_has_reason_but_no_secrets(http, caplog):
    headers = signed("POST", "/payments", PAY_BODY)
    sig = headers["X-Signature"]
    with caplog.at_level(logging.DEBUG, logger="hmacserver"):
        http.post("/payments", data=PAY_BODY.replace(b"100", b"7"), headers=headers)
        http.get("/payments/x\nFAKE-LOG-LINE", headers={})
    text = caplog.text
    assert "reason=bad_signature" in text and "key_id=client-a" in text
    assert "reason=malformed_header" in text
    for secret in (sig, KEY_A.hex(), "acc-1", headers["X-Nonce"]):
        assert secret not in text
    assert "\nFAKE-LOG-LINE" not in text                     # chống log injection


# --- chạy thật qua socket: client mẫu + server --------------------------------
@pytest.fixture
def live(keys):
    app = create_app(keys, InMemoryNonceStore())
    srv = make_server("127.0.0.1", 0, app, threaded=True)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield "http://127.0.0.1:%d" % srv.server_port
    srv.shutdown()
    t.join()


def test_sample_client_against_live_server(live):
    c = ApiClient(live, "client-a", KEY_A)
    assert "client-a" in repr(c) and KEY_A.hex() not in repr(c)
    r = c.create_payment("acc-1", "acc-2", 250, "USD")
    assert r.status_code == 201
    assert c.get_payment(r.json()["payment_id"]).json()["amount"] == 250
    assert c.get_payment("pay_" + "0" * 32).status_code == 404


def test_live_server_rejects_wrong_key_and_missing_headers(live):
    assert ApiClient(live, "client-a", KEY_B).create_payment("a", "b", 1).status_code == 401
    assert requests.get(live + "/payments/x").status_code == 401


def test_live_percent_encoded_query_is_verified(live):
    c = ApiClient(live, "client-a", KEY_A)
    assert c.request("GET", "/payments/pay_" + "0" * 32 + "?q=%7Ehello%20w&a=1").status_code == 404
