"""Test đơn vị cho canonical request (Issue #7)."""
import hashlib
import hmac

import pytest

from hmacauth import build_canonical_string, compute_signature
from hmacauth.canonical import canonical_path, canonical_query, split_target

KEY = bytes(range(32))
NONCE = "00112233445566778899aabbccddeeff"
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def build(**kw):
    args = dict(method="POST", path="/payments", query="b=2&a=1", body=b'{"amount":100}',
                key_id="client-a", timestamp=1700000000, nonce=NONCE)
    args.update(kw)
    return build_canonical_string(**args)


def test_test_vector_khop_openssl():
    """Vector trong docs/spec-v1.0.md (đã đối chiếu bằng sha256sum và openssl)."""
    c = build()
    assert c == (
        "1\nPOST\n/payments\na=1&b=2\n"
        "4d4bbe59c6aad22442cde199a6a8a5f034405fcd78fb5a81c24ef249de1c45f1\n"
        "client-a\n1700000000\n" + NONCE
    )
    assert compute_signature(KEY, c) == (
        "1eb5faf6fd48cf6ee61463463c1788695d9f84e86fb16a22580929464891eccf"
    )


def test_doc_lap_voi_cai_dat():
    """Tự dựng chuỗi và tính HMAC bằng thư viện chuẩn để đối chiếu."""
    body = b'{"amount":100}'
    manual = "\n".join(["1", "POST", "/payments", "a=1&b=2",
                        hashlib.sha256(body).hexdigest(), "client-a", "1700000000", NONCE])
    assert build() == manual
    assert compute_signature(KEY, manual) == hmac.new(KEY, manual.encode(), hashlib.sha256).hexdigest()


def test_method_khong_phan_biet_hoa_thuong():
    assert build(method="post") == build(method="POST")


def test_query_duoc_sap_xep():
    assert build(query="b=2&a=1") == build(query="a=1&b=2")
    assert canonical_query("z=1&a=2&a=1") == "a=1&a=2&z=1"


def test_query_rong_va_phan_tu_rong():
    assert canonical_query("") == ""
    assert canonical_query("&&a=1&") == "a=1"
    assert canonical_query("flag") == "flag="


def test_percent_encoding_chuan_hoa():
    assert canonical_path("/a%7eb") == "/a~b"          # unreserved được giải mã
    assert canonical_path("/a%2fb") == "/a%2Fb"        # hex viết hoa, %2F giữ nguyên
    assert canonical_path("/a%2Fb") == "/a%2Fb"
    assert canonical_path("/a b") == "/a%20b"          # ký tự thô được mã hóa
    assert canonical_path("/ă") == "/%C4%83"           # UTF-8
    assert canonical_path("/100%") == "/100%25"        # % lẻ
    assert canonical_query("q=a+b") == "q=a%2Bb"       # '+' không phải khoảng trắng


def test_hai_cach_viet_cung_nghia_ra_cung_chu_ky():
    assert build(path="/pay%7Ements", query="x=%7e") == build(path="/pay~ments", query="x=~")


def test_path_khac_nhau_cho_ket_qua_khac():
    assert build(path="/a/b") != build(path="/a%2Fb")


def test_body_rong_va_none():
    assert build(body=b"", query="").split("\n")[4] == EMPTY_SHA256
    assert build(body=None) == build(body=b"")


def test_khong_mo_ho_ranh_gioi_path_va_body():
    """path='/a' + body='b' phải khác path='/ab' + body=''. """
    assert build(path="/a", body=b"b") != build(path="/ab", body=b"")


def test_khong_the_chen_xuong_dong_qua_path_hoac_query():
    c = build(path="/a\nPOST", query="x=1\n2")
    assert len(c.split("\n")) == 8                      # luôn đúng 8 dòng




def test_truong_sai_dinh_dang_bi_tu_choi():
    for kw in (dict(key_id="a\nb"), dict(key_id=""), dict(key_id="x" * 33),
               dict(nonce="ABC"), dict(nonce=NONCE.upper()), dict(nonce=NONCE + "0"),
               dict(timestamp="01"), dict(timestamp=-1), dict(timestamp="1.5"),
               dict(method="PO ST"), dict(method="")):
        with pytest.raises(ValueError):
            build(**kw)
    with pytest.raises(ValueError):
        build(path="payments")                          # thiếu '/' đầu
    with pytest.raises(TypeError):
        build(body="chuoi-khong-phai-bytes")


def test_doi_bat_ky_truong_nao_deu_doi_canonical():
    base = build()
    for kw in (dict(method="PUT"), dict(path="/x"), dict(query="a=9"), dict(body=b"x"),
               dict(key_id="client-b"), dict(timestamp=1700000001),
               dict(nonce="ffeeddccbbaa99887766554433221100")):
        assert build(**kw) != base


def test_khoa_ngan_bi_tu_choi():
    with pytest.raises(ValueError):
        compute_signature(b"short", build())
    with pytest.raises(ValueError):
        compute_signature("khong-phai-bytes", build())


def test_split_target():
    assert split_target("/p?a=1&b=2") == ("/p", "a=1&b=2")
    assert split_target("/p") == ("/p", "")
    assert split_target("/p?a=1#frag") == ("/p", "a=1")
