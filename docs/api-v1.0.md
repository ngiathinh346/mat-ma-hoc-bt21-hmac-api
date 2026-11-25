# Tài liệu API mô phỏng v1.0

Phụ thuộc: `docs/spec-v1.0.md` (giao thức ký). Tài liệu này mô tả phần API, bảng mã lỗi và quy tắc log của server (Issue #3).

## 1. Quy ước chung

- Mọi request **bắt buộc** có 5 header xác thực: `X-Auth-Version`, `X-Key-Id`, `X-Timestamp`, `X-Nonce`, `X-Signature` (xem spec mục 2).
- Body (nếu có) là JSON UTF-8, `Content-Type: application/json`. Server băm **byte thô** của body, không băm lại JSON đã parse.
- Body tối đa **16 KiB** (`MAX_BODY_BYTES`), kiểm tra trước khi băm.
- Mọi response là JSON.
- Xác thực luôn chạy **trước** định tuyến và kiểm tra nghiệp vụ: request chưa xác thực nhận `401` cho cả đường dẫn không tồn tại, nên không dò được đường dẫn hay `payment_id`.

## 2. Endpoint

### POST /payments

Tạo giao dịch.

Body mẫu:

```json
{"from": "acc-1", "to": "acc-2", "amount": 100, "currency": "VND"}
```

| Trường | Kiểu | Ràng buộc |
|---|---|---|
| `from`, `to` | string | `^[A-Za-z0-9_-]{1,32}$` |
| `amount` | số nguyên | `1 <= amount <= 1 000 000 000` (không nhận số thực, bool, chuỗi) |
| `currency` | string | `VND` hoặc `USD` |

Chỉ nhận đúng 4 trường trên; thừa hoặc thiếu trường đều bị `400`.

Thành công: `201`

```json
{"payment_id": "pay_<32 hex>", "from": "acc-1", "to": "acc-2", "amount": 100, "currency": "VND", "status": "created"}
```

### GET /payments/{id}

`id` có dạng `pay_<32 hex thường>`. Thành công: `200`, cùng cấu trúc như trên. Client chỉ xem được giao dịch do **chính `key_id` của mình** tạo; giao dịch của client khác trả `404` như không tồn tại.

## 3. Bảng mã lỗi

### 3.1 Lỗi xác thực: một phản hồi duy nhất

| HTTP | Body | Khi nào |
|---|---|---|
| `401` | `{"error": "unauthorized"}` | Mọi lỗi xác thực, không phân biệt nguyên nhân |

Header, thời gian xử lý và body của `401` giống hệt nhau cho mọi nguyên nhân, nên client (và kẻ tấn công) không biết `key_id` có tồn tại không, khóa đã thu hồi chưa, hay lệch giờ hay sai chữ ký.

Lý do chi tiết (chỉ ghi log nội bộ), lấy từ `hmacauth.Reason`:

| Mã nội bộ | Ý nghĩa |
|---|---|
| `malformed_header` | thiếu hoặc sai định dạng header |
| `unsupported_version` | `X-Auth-Version` khác `1` |
| `malformed_request` | method hoặc request-target không hợp lệ |
| `unknown_key` | `key_id` không tồn tại |
| `revoked_key` | khóa đã bị thu hồi |
| `key_invalid` | khóa trong store ngắn hơn 32 byte |
| `timestamp_out_of_window` | `|now - timestamp| > W` |
| `bad_signature` | chữ ký không khớp |
| `replay` | nonce đã dùng trong thời hạn TTL |
| `internal_error` | lỗi bất ngờ, từ chối theo nguyên tắc fail-closed |

### 3.2 Lỗi khác

| HTTP | Body | Khi nào | Xảy ra trước hay sau xác thực |
|---|---|---|---|
| `400` | `{"error": "bad_request"}` | body POST sai JSON hoặc sai ràng buộc | sau |
| `404` | `{"error": "not_found"}` | đường dẫn không có, `id` sai dạng, không tồn tại hoặc của client khác | sau |
| `405` | `{"error": "method_not_allowed"}` | sai method trên đường dẫn có thật | sau |
| `413` | `{"error": "payload_too_large"}` | body lớn hơn 16 KiB | trước (không băm body) |
| `500` | `{"error": "internal_error"}` | lỗi bất ngờ trong xử lý nghiệp vụ | sau |

Lỗi `413` không tiết lộ thông tin về khóa nên được phép trả trước xác thực.

## 4. Quy tắc log an toàn

Mỗi request xác thực thất bại ghi **một dòng log**: thời gian, `reason`, `key_id` (chỉ khi đã qua kiểm tra định dạng), method, path, địa chỉ client.

**Không bao giờ ghi:** khóa, `X-Signature`, canonical string, body, toàn bộ header. Giá trị do client kiểm soát (path) được ghi bằng `repr` để chống chèn dòng log giả (log injection).

## 5. Ví dụ phản hồi

```
HTTP/1.1 401 UNAUTHORIZED
Content-Type: application/json

{"error":"unauthorized"}
```

## 6. Chạy server và client mẫu

```
# 1. Sinh khóa (file nằm trong keys/, đã gitignore; lệnh không in khóa ra màn hình)
python -m server.keygen keys/keys.json client-a

# 2. Chạy server (từ thư mục 03_SourceCode)
python -m server --keys keys/keys.json --port 8000 --window 60
```

Client mẫu (`client/client.py`):

```python
from client.client import ApiClient
from client.clock import SyncedClock
from server.key_store import InMemoryKeyStore

key = InMemoryKeyStore.from_file("keys/keys.json").get("client-a").key
clock = SyncedClock()
c = ApiClient("http://127.0.0.1:8000", "client-a", key, clock=clock)
r = c.create_payment("acc-1", "acc-2", 100, "VND")
if r.status_code == 401:        # có thể lệch đồng hồ: lấy giờ server từ header Date rồi thử lại
    clock.sync_from_response(r)
```

## 7. Nonce store và sai số đồng hồ

- Cửa sổ: `|now - timestamp| <= W` (mặc định W = 60 s, gồm cả hai đầu mút).
- Nonce chỉ được ghi **sau khi chữ ký đúng**; TTL = `2W`; tách theo `key_id`; `check_and_add` nguyên tử (một khóa khóa luồng cho cả bước kiểm tra và ghi).
- Nonce còn hiệu lực đến hết thời điểm hết hạn (so sánh `<`), để không có khoảnh khắc nào request còn trong cửa sổ mà nonce đã bị quên.
- Bản ghi quá hạn được xóa mỗi lần gọi (heap theo thời điểm hết hạn). Mỗi `key_id` tối đa 100 000 nonce còn hạn; vượt mức thì từ chối (fail-closed, lý do `internal_error` trong log).
- Client lệch đồng hồ quá W bị `401`; `SyncedClock` ước lượng độ lệch từ header `Date` của server (kể cả trên phản hồi `401`).
- Giới hạn: nonce store nằm trong bộ nhớ, mất khi khởi động lại (xem spec mục 8).
