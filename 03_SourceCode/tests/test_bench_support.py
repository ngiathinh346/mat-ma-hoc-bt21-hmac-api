from bench.support import KEY_ID, T0, FakeClock, make_request, new_key_store, new_nonce_store
from hmacauth import verify_request


def _setup():
    ks, key = new_key_store()
    return ks, key, new_nonce_store(FakeClock(T0))


def test_valid_request_then_replay_blocked():
    ks, key, store = _setup()
    req = make_request(key, b"{}", T0)
    assert verify_request(req, ks, store, T0, 60).ok
    second = verify_request(req, ks, store, T0, 60)
    assert not second.ok and second.reason == "replay"


def test_window_edges():
    ks, key, store = _setup()
    assert verify_request(make_request(key, b"{}", T0 - 60), ks, store, T0, 60).ok
    assert not verify_request(make_request(key, b"{}", T0 - 61), ks, store, T0, 60).ok


def test_store_ttl_expiry_with_fake_clock():
    clock = FakeClock(T0)
    store = new_nonce_store(clock)
    assert store.check_and_add(KEY_ID, "n", 120)
    assert not store.check_and_add(KEY_ID, "n", 120)
    clock.advance(121)
    assert store.check_and_add(KEY_ID, "n", 120)