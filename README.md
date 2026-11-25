# Bài tập nhóm 21 - Xác thực yêu cầu API bằng HMAC-SHA-256

Học phần Mật mã học / Mã hóa và ứng dụng - HUIT

## Thành viên
| Tên Sinh Viên|MSSV| Vai trò |
|---|---|---|
|Nguyễn Gia Thịnh |2033240326 | Lõi giao thức |
|Vũ Bá Thành |2033240317 | Server và quản lý trạng thái |
|Nguyễn Hưng Thịnh |2033240327 | Kiểm thử và tấn công mô phỏng |
|Nguyễn Đình Cường |2033240047| Benchmark và phân tích số liệu |
|Lê Gia Thịnh |2033240324 | Tài liệu, slide và demo |

## Môi trường
- Python 3.12 (cả nhóm dùng cùng phiên bản)
- Thư viện: xem `requirements.txt`

## Cài đặt
    python -m venv .venv
    # Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
    pip install -r requirements.txt

## Chạy test
    pytest 03_SourceCode/tests

## Chạy server / client / benchmark
(sẽ bổ sung khi có code)

## Quy ước làm việc
- Không push thẳng lên `main`. Mỗi việc một Issue, một nhánh, một Pull Request.
- Cần ít nhất 1 người review trước khi merge.
- Không commit khóa, mật khẩu, file `.env`.
- Đặc tả giao thức: `docs/spec-v1.0.md`
