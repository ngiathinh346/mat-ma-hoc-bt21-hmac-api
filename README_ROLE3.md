# Vai trò 3 – Kiểm thử và tấn công mô phỏng (BT21 HMAC API)

Người thực hiện: Nguyễn Hưng Thịnh – MSSV 2033240327.

- `03_SourceCode/attacks/scenarios.py` – 25 kịch bản tấn công chạy trên server Flask thật (KeyStore, NonceStore thật, đồng hồ giả)
- `03_SourceCode/attacks/simulate.py` – in kết quả Mong doi / Thuc te / Ket qua để quay demo
- `03_SourceCode/tests/test_attack_scenarios.py`, `test_attack_data.py` – 58 test pytest dùng chung kịch bản
- `05_TestData/` – dữ liệu test (`sample_payments.json`, `skew_cases.json`) và bảng kết quả (`attack_results.md`)
- `04_Program/` – file .bat chạy nhanh trên Windows

Chạy: `pytest` (kỳ vọng 173 passed) và `cd 03_SourceCode && python -m attacks.simulate` (kỳ vọng 25/25 kịch bản ĐẠT).
