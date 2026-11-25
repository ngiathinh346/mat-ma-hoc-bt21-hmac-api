import json
import os
import threading

import pytest

from server import keygen
from server.key_store import InMemoryKeyStore, KeyStoreError

K1 = bytes(range(32))
K2 = bytes(range(32, 64))


def test_add_get_and_isolation_per_key_id():
    s = InMemoryKeyStore()
    s.add("client-a", K1)
    s.add("client-b", K2)
    assert s.get("client-a").key == K1
    assert s.get("client-b").key == K2
    assert s.get("nobody") is None
    assert s.key_ids() == ["client-a", "client-b"]


@pytest.mark.parametrize("key_id", ["", "a b", "x" * 33, "a\nb", "é"])
def test_rejects_bad_key_id(key_id):
    with pytest.raises(KeyStoreError):
        InMemoryKeyStore().add(key_id, K1)


def test_rejects_short_key_and_duplicate():
    s = InMemoryKeyStore()
    with pytest.raises(KeyStoreError):
        s.add("client-a", b"short")
    s.add("client-a", K1)
    with pytest.raises(KeyStoreError):
        s.add("client-a", K2)           # không cho ghi đè khóa đang có
    assert s.get("client-a").key == K1


def test_revoke():
    s = InMemoryKeyStore()
    s.add("client-a", K1)
    assert s.revoke("client-a") is True
    assert s.get("client-a").revoked is True
    assert s.revoke("missing") is False


def test_file_round_trip_and_revoke_persists(tmp_path):
    path = str(tmp_path / "keys.json")
    s = InMemoryKeyStore(path)
    s.add("client-a", K1)
    s.add("client-b", K2)
    s.revoke("client-b")

    loaded = InMemoryKeyStore.from_file(path)
    assert loaded.get("client-a").key == K1 and not loaded.get("client-a").revoked
    assert loaded.get("client-b").revoked
    loaded.revoke("client-a")           # từ file nạp lên vẫn ghi ngược lại được
    assert InMemoryKeyStore.from_file(path).get("client-a").revoked
    assert [f for f in os.listdir(tmp_path) if f.endswith(".tmp")] == []


@pytest.mark.parametrize("content", [
    "not json",
    "{}",
    '{"keys": [{"key_id": "a"}]}',
    json.dumps({"keys": [{"key_id": "a", "key": "zz"}]}),
    json.dumps({"keys": [{"key_id": "a", "key": "00" * 8}]}),     # khóa quá ngắn
    json.dumps({"keys": [{"key_id": "a", "key": "00" * 32},
                         {"key_id": "a", "key": "11" * 32}]}),   # trùng key_id
])
def test_from_file_rejects_bad_content(tmp_path, content):
    path = tmp_path / "keys.json"
    path.write_text(content)
    with pytest.raises(KeyStoreError):
        InMemoryKeyStore.from_file(str(path))


def test_error_message_does_not_leak_key(tmp_path):
    secret = "ab" * 32
    path = tmp_path / "keys.json"
    path.write_text(json.dumps({"keys": [{"key_id": "bad id", "key": secret}]}))
    with pytest.raises(KeyStoreError) as exc:
        InMemoryKeyStore.from_file(str(path))
    assert secret not in str(exc.value)


def test_from_file_missing(tmp_path):
    with pytest.raises(KeyStoreError):
        InMemoryKeyStore.from_file(str(tmp_path / "nope.json"))


def test_concurrent_add_same_key_id_only_one_wins():
    s = InMemoryKeyStore()
    results = []

    def worker():
        try:
            s.add("client-a", K1)
            results.append(True)
        except KeyStoreError:
            results.append(False)

    threads = [threading.Thread(target=worker) for _ in range(20)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert results.count(True) == 1


def test_keygen_creates_and_appends_without_printing_keys(tmp_path, capsys):
    path = str(tmp_path / "sub" / "keys.json")
    assert keygen.main([path, "client-a"]) == 0
    assert keygen.main([path, "client-b"]) == 0
    s = InMemoryKeyStore.from_file(path)
    assert s.key_ids() == ["client-a", "client-b"]
    assert len(s.get("client-a").key) == 32
    out = capsys.readouterr().out
    assert s.get("client-a").key.hex() not in out
    assert keygen.main([path, "client-a"]) == 1      # trùng key_id
