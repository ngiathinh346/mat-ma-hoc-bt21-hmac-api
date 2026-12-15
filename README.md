# Bài tập nhóm 21 - Xác thực yêu cầu API bằng HMAC-SHA-256

Học phần Mật mã học / Mã hóa và ứng dụng - Trường Đại học Công Thương TP. HCM (HUIT)

## Thành viên
| Tên sinh viên | MSSV | Vai trò |
|---|---|---|
| Nguyễn Gia Thịnh | 2033240326 | Nhóm trưởng, lõi giao thức (`hmacauth`) |
| Vũ Bá Thành | 2033240317 | Máy chủ Flask và quản lý trạng thái |
| Nguyễn Hưng Thịnh | 2033240327 | Kiểm thử và 25 kịch bản tấn công mô phỏng |
| Nguyễn Đình Cường | 2033240047 | Benchmark và phân tích số liệu |
| Lê Gia Thịnh | 2033240324 | Tổng hợp kết quả, kiểm tra,  slide, báo cáo word |

## Môi trường & Cài đặt
- Python 3.12
- Cài thư viện:
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt