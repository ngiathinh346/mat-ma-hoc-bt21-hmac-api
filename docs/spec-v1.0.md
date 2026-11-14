# Đặc tả giao thức v1.0 - Xác thực request API bằng HMAC-SHA-256

Trạng thái: **bản đề xuất của nhóm trưởng, chờ cả nhóm duyệt trong buổi họp** (Issue #2).
Thay thế `spec-v0.1.md`. Mã tham chiếu: `03_SourceCode/hmacauth/`.

## 1. Quyết định đã chốt trong v1.0 (cần cả nhóm xác nhận)

| # | Câu hỏi mở ở v0.1 | Quyết định đề xuất | Lý do |
|---|---|---|---|
| 1 | Cửa sổ W mặc định | **W = 60 giây**, cấu hình được; TTL nonce = **2W** | Đủ rộng cho lệch đồng hồ và trễ mạng thông thường; vẫn nhỏ để nonce store gọn. Thực nghiệm sẽ khảo sát 30s/120s/300s |
| 2 | Lưu khóa | Khóa nạp từ file JSON do **script sinh khi chạy** (không commit); `KeyStore` là interface, vai trò 2 cài đặt | Đề cấm bí mật trong mã nguồn |
| 3 | Mô phỏng trễ mạng và lệch đồng hồ | Hàm xác minh nhận tham số `now` (đồng hồ giả); client cho phép truyền `timestamp` tay | Test xác định, không phải `sleep` |
| 4 | Độ dài khóa | Tối thiểu **32 byte** (256 bit), sinh bằng `secrets.token_bytes` | Khớp độ dài đầu ra SHA-256 |
| 5 | Dấu `+` trong query | Coi là ký tự thường, mã hóa thành `%2B` | Tránh hai bên hiểu khác nhau (`+` có phải khoảng trắng không) |
| 6 | Timing oracle của key_id | Khi key_id không tồn tại hoặc đã thu hồi, vẫn tính một HMAC giả | Giảm chênh lệch thời gian giữa các nhánh lỗi |

## 2. Header

| Header | Định dạng | Ví dụ |
|---|---|---|
| `X-Auth-Version` | đúng chuỗi `1` | `1` |
| `X-Key-Id` | `^[A-Za-z0-9_-]{1,32}$` | `client-a` |
| `X-Timestamp` | Unix epoch giây UTC, số nguyên, **không có số 0 đứng đầu** (`^(0|[1-9][0-9]{0,11})$`) | `1700000000` |
| `X-Nonce` | 16 byte ngẫu nhiên (CSPRNG), hex **thường**, 32 ký tự | `00112233445566778899aabbccddeeff` |
| `X-Signature` | HMAC-SHA-256, hex **thường**, 64 ký tự | xem vector ở mục 5 |

## 3. Canonical string

Gồm **đúng 8 dòng**, nối bằng ký tự xuống dòng `LF` (0x0A), mã hóa UTF-8, **không có LF ở cuối**:

```
1
<METHOD>
<canonical path>
<canonical query>
<hex thường của SHA-256(body)>
<key_id>
<timestamp>
<nonce>
```

Quy tắc chuẩn hóa:

- **METHOD:** chuyển thành chữ in hoa, khớp `^[A-Z]{1,10}$`.
- **Path:** lấy từ request-target thô (bỏ query và fragment), bắt buộc bắt đầu bằng `/`. Không giải quyết `.` và `..`.
- **Query:** tách theo `&`, bỏ phần tử rỗng, mỗi phần tử tách tại dấu `=` đầu tiên (không có `=` thì giá trị rỗng), chuẩn hóa từng khóa và giá trị, sắp xếp tăng dần theo cặp (khóa, giá trị), nối `k=v` bằng `&`. Không có query thì dòng này **rỗng**.
- **Percent-encoding (áp dụng cho path và query):**
  - `%XX` của ký tự unreserved (`A-Z a-z 0-9 - . _ ~`) được giải mã (`%7e` thành `~`).
  - Mọi ký tự khác được mã hóa UTF-8 và viết `%XX` **chữ hoa** (`%2f` thành `%2F`). Riêng path giữ nguyên dấu `/` thô.
  - `%2F` **không** tương đương `/` (hai path khác nhau).
  - `%` lẻ thành `%25`; ký tự điều khiển, kể cả xuống dòng, luôn bị mã hóa nên không thể chèn thêm dòng.
- **Body:** byte thô của body (chưa parse JSON). Body rỗng dùng `SHA-256("")` = `e3b0c442...b855`.
- Các trường `key_id`, `timestamp`, `nonce` đã bị ràng buộc định dạng nên không chứa LF. Cùng với việc path và query đã mã hóa, **ranh giới giữa các dòng không mơ hồ**.

Chữ ký: `signature = hex(HMAC-SHA256(client_key, canonical_string))`.

## 4. Quy trình xác minh của server (thứ tự cố định)

1. Đủ 5 header và đúng định dạng; `X-Auth-Version` phải là `1`.
2. Dựng canonical string từ request; sai định dạng thì từ chối.
3. Tra `key_id`: không tồn tại hoặc đã thu hồi thì từ chối (vẫn tính HMAC giả).
4. Cửa sổ thời gian: `|now - timestamp| <= W`.
5. Tính lại HMAC và so sánh bằng `hmac.compare_digest`.
6. **Chỉ khi chữ ký đúng:** `NonceStore.check_and_add(key_id, nonce, ttl = 2W)`. Nonce đã thấy thì từ chối (replay).

**Vì sao TTL nonce là 2W:** một request có timestamp `t` có thể được chấp nhận trong khoảng thời gian server từ `t - W` đến `t + W`. Nonce phải được nhớ từ lần chấp nhận sớm nhất đến hết `t + W`, tức tối đa 2W. Sau thời điểm đó, request cũ bị chặn bởi cửa sổ thời gian nên nonce không còn cần lưu.

**Vì sao ghi nonce sau khi chữ ký đúng:** nếu ghi trước, kẻ tấn công không có khóa vẫn gửi được vô số request nonce ngẫu nhiên để làm đầy nonce store (tấn công cạn bộ nhớ).

**Fail-closed:** mọi ngoại lệ (ví dụ nonce store lỗi) đều dẫn đến từ chối.

### Phản hồi lỗi

Mọi lỗi xác thực trả về **cùng một phản hồi**: HTTP `401`, body `{"error": "unauthorized"}`. Lý do chi tiết chỉ ghi vào log nội bộ (không ghi khóa, tag, body):

| Mã lý do (nội bộ) | Ý nghĩa |
|---|---|
| `malformed_header` | thiếu hoặc sai định dạng header |
| `unsupported_version` | `X-Auth-Version` khác `1` |
| `malformed_request` | request-target hoặc method không hợp lệ |
| `unknown_key` / `revoked_key` | key_id không tồn tại / đã thu hồi |
| `key_invalid` | khóa trong store ngắn hơn 32 byte |
| `timestamp_out_of_window` | timestamp ngoài cửa sổ |
| `bad_signature` | chữ ký không khớp |
| `replay` | nonce đã dùng |
| `internal_error` | lỗi bất ngờ (đã từ chối theo fail-closed) |

## 5. Test vector (đối chiếu bằng `sha256sum` và `openssl`)

- Khóa: 32 byte `00 01 02 ... 1f` (hex: `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`)
- Request: `POST /payments?b=2&a=1`, body `{"amount":100}` (14 byte, không có xuống dòng cuối)
- `key_id` = `client-a`, `timestamp` = `1700000000`, `nonce` = `00112233445566778899aabbccddeeff`

Canonical string:

```
1
POST
/payments
a=1&b=2
4d4bbe59c6aad22442cde199a6a8a5f034405fcd78fb5a81c24ef249de1c45f1
client-a
1700000000
00112233445566778899aabbccddeeff
```

`X-Signature` = `1eb5faf6fd48cf6ee61463463c1788695d9f84e86fb16a22580929464891eccf`

## 6. Giao diện module (hợp đồng giữa các vai trò)

```python
# hmacauth/signer.py (client)
sign_request(key_id, key, method, url, body=b"", *, timestamp=None, nonce=None) -> dict[str, str]

# hmacauth/verifier.py (server)
verify_request(request: Request, key_store, nonce_store, now, window=60) -> VerifyResult

# hmacauth/interfaces.py
Request(method, target, headers, body)        # target là request-target thô, ví dụ "/payments?b=2&a=1"
KeyRecord(key_id, key, revoked=False)
VerifyResult(ok, reason, key_id=None)

class KeyStore:   get(key_id) -> KeyRecord | None
class NonceStore: check_and_add(key_id, nonce, ttl) -> bool    # True = nonce mới (chấp nhận), False = đã thấy
```

**Yêu cầu riêng cho vai trò 2 (server):**

- `NonceStore.check_and_add` phải **nguyên tử** (hai request đồng thời cùng nonce chỉ một cái được True), nonce tách theo `key_id`, tự xóa bản ghi quá hạn.
- Server phải giới hạn kích thước body trước khi băm, và đưa **body thô** (bytes) vào `Request`, không phải JSON đã parse lại.
- Chỉ trả `PUBLIC_STATUS` và `PUBLIC_ERROR` cho client; lý do (`reason`) chỉ vào log.

## 7. API mô phỏng

| Method | Path | Mô tả |
|---|---|---|
| POST | `/payments` | Body JSON `{"from","to","amount","currency"}`, trả `201` kèm `payment_id` |
| GET | `/payments/{id}` | Trả thông tin giao dịch |

## 8. Phạm vi và giới hạn (đưa vào báo cáo)

- HMAC dùng khóa đối xứng nên **không có non-repudiation** (server cũng tạo được chữ ký hợp lệ).
- Không bảo vệ **tính bí mật** của body; cần TLS khi triển khai thực tế.
- Phụ thuộc đồng hồ: lệch hơn W giữa client và server gây false reject.
- Nonce store trong bộ nhớ không chia sẻ giữa nhiều tiến trình hoặc máy chủ, và mất khi khởi động lại (trong khoảng 2W sau khi khởi động lại, replay có thể lọt nếu timestamp còn trong cửa sổ).
- Không chống được kẻ tấn công đã lấy được khóa client; cần quy trình thu hồi và xoay khóa.
- Số liệu đo trên một máy, không ngoại suy cho môi trường khác.

## 9. Tài liệu tham chiếu

- RFC 2104: HMAC: Keyed-Hashing for Message Authentication.
- FIPS 198-1: The Keyed-Hash Message Authentication Code (HMAC).
- FIPS 180-4: Secure Hash Standard (SHA-256).
- RFC 3986: URI Generic Syntax (percent-encoding, unreserved characters).
- Python 3.12 docs: `hmac.compare_digest`, `secrets`.
