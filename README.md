# Bài tập nhóm 21 - Xác thực yêu cầu API bằng HMAC-SHA-256

Học phần **Mật mã học / Mã hóa và ứng dụng** — Trường Đại học Công Thương TP. HCM (HUIT)  
Đề tài: *Xác thực yêu cầu API bằng HMAC-SHA-256 (Chống giả mạo, chống sửa đổi và chống phát lại)*

## Thành viên nhóm 21

| Tên sinh viên | MSSV | Vai trò |
| :--- | :--- | :--- |
| Nguyễn Gia Thịnh | 2033240326 | Nhóm trưởng, lõi giao thức (`hmacauth`) |
| Vũ Bá Thành | 2033240317 | Máy chủ Flask và quản lý trạng thái |
| Nguyễn Hưng Thịnh | 2033240327 | Kiểm thử và 25 kịch bản tấn công mô phỏng |
| Nguyễn Đình Cường | 2033240047 | Benchmark và phân tích số liệu |
| Lê Gia Thịnh | 2033240324 | Tổng hợp kết quả, báo cáo, slide và demo |

## Cấu trúc thư mục

- `01_BaoCao/`: Báo cáo tổng hợp (`BaoCao_Nhom21_HMAC.docx`)
- `02_Presentation/`: Slide thuyết trình (`Slide_Nhom21_HMAC.pptx`)
- `03_SourceCode/`: Mã nguồn chính (`hmacauth/`, `server/`, `client/`, `attacks/`, `bench/`, `tests/`)
- `04_Program/`: Script chạy nhanh trên Windows (`run_tests.bat`, `run_attack_demo.bat`)
- `05_TestData/`: Dữ liệu kiểm thử và kết quả 25 kịch bản tấn công (`attack_results.md`)
- `06_ExperimentalResults/`: Số liệu benchmark (`summary.csv`, `raw.csv`, `environment.json`) và 6 biểu đồ `.svg`
- `07_GroupWork/`: Bảng phân công (`contribution.md`) và nhật ký họp nhóm (`meeting-log.md`)
- `08_Demo/`: Script minh họa tương tác client/server và các tình huống tấn công (`demo_client.py`)
- `docs/`: Đặc tả giao thức (`spec-v1.0.md`) và tài liệu API (`api-v1.0.md`)

## Môi trường & Cài đặt

- Python 3.12+ (đã kiểm thử thực tế trên Python 3.14.7)
- Tạo môi trường ảo và cài thư viện từ thư mục gốc:

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```
```bash
Update phiên bản mới (nếu chưa lên): python.exe -m pip install --upgrade pip
```
## Hướng dẫn chạy nhanh

### 1. Chạy toàn bộ bộ kiểm thử (173 test)

```bash
python -m pytest
```

*(Hoặc chạy file `04_Program\run_tests.bat` trên Windows sau khi đã kích hoạt môi trường.)*

### 2. Chạy mô phỏng 25 kịch bản tấn công

```bash
cd 03_SourceCode
python -m attacks.simulate
```

*(Hoặc chạy file `04_Program\run_attack_demo.bat` trên Windows.)*

### 3. Chạy Demo Server & Client

Mở **Terminal 1** (khởi động máy chủ Flask tại `http://127.0.0.1:8000`):

```bash
cd 03_SourceCode
python -m server
```

Mở **Terminal 2** tại thư mục gốc để chạy kịch bản demo (request hợp lệ 201/200, replay, sửa body, sai khóa, lệch timestamp và thiếu chữ ký trả về 401):

```bash
python 08_Demo/demo_client.py 03_SourceCode/keys/keys.json
```

### 4. Chạy Benchmark thu thập số liệu

```bash
cd 03_SourceCode
python -m bench.run_bench
```
