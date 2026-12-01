# Đóng góp – Nguyễn Hưng Thịnh (Vai trò 3)

| Họ tên | MSSV | Vai trò | Sản phẩm đã làm | Ghi chú |
|---|---|---|---|---|
| Nguyễn Hưng Thịnh | 2033240327 | Vai trò 3 – Kiểm thử và tấn công mô phỏng | Việc #5: bộ test tấn công `03_SourceCode/tests/test_attack_scenarios.py` và `test_attack_data.py` (58 test, chạy trên hệ thống thật, vượt yêu cầu tối thiểu 12 ca). Việc #10: 25 kịch bản tấn công dùng chung `03_SourceCode/attacks/scenarios.py`, script demo `attacks/simulate.py`. Dữ liệu test: `05_TestData/sample_payments.json`, `skew_cases.json`, bảng kết quả `attack_results.md`. | Đồng hồ giả, không dùng `sleep`; lý do từ chối đọc từ log server. Đã thử đột biến: tắt kiểm tra nonce hoặc cửa sổ thời gian thì test báo lỗi. |

Cách chạy (từ thư mục gốc repo, đã cài `requirements.txt`):

```powershell
pytest                              # toàn bộ test của nhóm, kỳ vọng: 173 passed
cd 03_SourceCode
python -m attacks.simulate          # kỳ vọng: TONG KET: 25/25 kich ban DAT
python -m attacks.simulate --only S06 S13   # chạy riêng vài kịch bản để quay demo
```
