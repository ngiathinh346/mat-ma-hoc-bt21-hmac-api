# Đặc tả giao thức v0.1

## Header của request
| Header | Ý nghĩa |
|---|---|
| X-Auth-Version | `1` |
| X-Key-Id | Định danh client, khớp `^[A-Za-z0-9_-]{1,32}$` |
| X-Timestamp | Unix epoch giây (UTC), số nguyên |
| X-Nonce | 16 byte ngẫu nhiên, hex thường (32 ký tự) |
| X-Signature | HMAC-SHA-256, hex thường (64 ký tự) |

## Canonical string
Các dòng nối bằng `\n`, mã hóa UTF-8, không có `\n` cuối:

    1
    <METHOD in hoa>
    <path, percent-encode chuẩn hóa, không có query>
    <query: cặp k=v percent-encode, sắp xếp theo k rồi v, nối bằng &; rỗng nếu không có>
    <hex thường của SHA-256(body); body rỗng thì dùng SHA-256 của chuỗi rỗng>
    <key_id>
    <timestamp>
    <nonce>

Chữ ký: `signature = hex(HMAC-SHA256(client_key, canonical_string))`

Vì path, query đã percent-encode và key_id, nonce bị ràng buộc định dạng, các trường không chứa `\n`, nên ranh giới giữa các trường không mơ hồ.

## Quy trình xác minh của server (thứ tự cố định)
1. Đủ header, đúng định dạng (regex)
2. Tra `key_id`: không tồn tại hoặc đã thu hồi thì từ chối
3. `|now - timestamp| <= W` (mặc định W = 60 giây)
4. Tính lại HMAC, so sánh bằng `hmac.compare_digest`
5. Chỉ khi chữ ký đúng: kiểm tra và ghi nonce theo từng `key_id`. Nonce trùng thì từ chối (replay). TTL của nonce là 2W.

Mọi lỗi xác thực trả về cùng một phản hồi: `401 {"error": "unauthorized"}`. Lý do chi tiết chỉ ghi vào log nội bộ (không ghi khóa hay tag).

## API mô phỏng
| Method | Path | Mô tả |
|---|---|---|
| POST | /payments | Body JSON `{"from","to","amount","currency"}`, trả `201` kèm `payment_id` |
| GET | /payments/{id} | Trả thông tin giao dịch |

## Giao diện module lõi (`03_SourceCode/hmacauth/`)
- `canonical.build_canonical_string(method, path, query, body, key_id, timestamp, nonce) -> str`
- `signer.sign_request(key_id, key, method, url, body) -> dict` (trả các header)
- `verifier.verify_request(request, key_store, nonce_store, now, window) -> VerifyResult(ok, reason)`
- `KeyStore.get(key_id)`; `NonceStore.check_and_add(key_id, nonce, ttl) -> bool`

## Câu hỏi còn mở (cả nhóm quyết trong buổi họp)
- Cửa sổ W mặc định, và lưu key trong file hay trong bộ nhớ
- Cách mô phỏng độ trễ mạng và lệch đồng hồ trong test