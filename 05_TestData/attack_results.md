# Ket qua mo phong tan cong (vai tro 3)

Sinh tu `python -m attacks.simulate`. Cot Thuc te la ma HTTP client nhan duoc kem ly do trong log noi bo cua server (client khong bao gio thay ly do).

| ID | Kich ban | So kiem tra | Ket qua |
|---|---|---|---|
| S01 | Request hop le (doi chung) | 2 | DAT |
| S02 | Sua body (doi so tien, nguoi nhan) | 2 | DAT |
| S03 | Sua duong dan | 1 | DAT |
| S04 | Sua method | 1 | DAT |
| S05 | Sua query | 2 | DAT |
| S06 | Phat lai request (replay) | 3 | DAT |
| S07 | Timestamp qua cu | 2 | DAT |
| S08 | Timestamp o tuong lai | 2 | DAT |
| S09 | Bien cua so thoi gian W = 60s | 4 | DAT |
| S10 | Tre mang | 2 | DAT |
| S11 | Lech dong ho cong don voi tre mang | 12 | DAT |
| S12 | key_id khong ton tai | 1 | DAT |
| S13 | Khoa da bi thu hoi | 3 | DAT |
| S14 | Ky bang khoa cua nguoi khac | 2 | DAT |
| S15 | Chu ky sai dinh dang hoac sai gia tri | 6 | DAT |
| S16 | Thieu header xac thuc | 7 | DAT |
| S17 | Cung nonce, khac client | 3 | DAT |
| S18 | Ranh gioi mo ho path/query/body | 3 | DAT |
| S19 | Nonce het han roi gui lai | 3 | DAT |
| S20 | Doc giao dich cua client khac | 2 | DAT |
| S21 | Body qua lon | 1 | DAT |
| S22 | Phan hoi 401 khong lo ly do | 2 | DAT |
| S23 | Lam day nonce store | 2 | DAT |
| S24 | Gia tri header rac | 11 | DAT |
| S25 | Lam moi request cu bat duoc | 4 | DAT |

## Chi tiet

### S01 - Request hop le (doi chung)

Tan cong: khong tan cong; kiem tra he thong van phuc vu dung

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| tao giao dich | 201 | 201 | dat |
| doc lai giao dich cua minh | 200 | 200 | dat |

### S02 - Sua body (doi so tien, nguoi nhan)

Tan cong: giu chu ky cu, doi noi dung giao dich

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| doi so tien 150000 -> 15000000 | 401 (log: bad_signature) | 401 (log: bad_signature) | dat |
| doi tai khoan nhan | 401 (log: bad_signature) | 401 (log: bad_signature) | dat |

### S03 - Sua duong dan

Tan cong: giu chu ky cu, doi id giao dich trong path

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| giu chu ky, doi id giao dich | 401 (log: bad_signature) | 401 (log: bad_signature) | dat |

### S04 - Sua method

Tan cong: lay chu ky cua GET gui thanh DELETE

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| chu ky cua GET, gui bang DELETE | 401 (log: bad_signature) | 401 (log: bad_signature) | dat |

### S05 - Sua query

Tan cong: doi hoac them tham so query

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| doi tham so query | 401 (log: bad_signature) | 401 (log: bad_signature) | dat |
| them tham so query | 401 (log: bad_signature) | 401 (log: bad_signature) | dat |

### S06 - Phat lai request (replay)

Tan cong: gui lai nguyen xi request da duoc chap nhan

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| lan 1 (hop le) | 201 | 201 | dat |
| lan 2 (phat lai) | 401 (log: replay) | 401 (log: replay) | dat |
| lan 3 (sau 30 giay) | 401 (log: replay) | 401 (log: replay) | dat |

### S07 - Timestamp qua cu

Tan cong: gui request ky tu qua khu xa

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| timestamp cu 61 giay | 401 (log: timestamp_out_of_window) | 401 (log: timestamp_out_of_window) | dat |
| timestamp cu 1 gio | 401 (log: timestamp_out_of_window) | 401 (log: timestamp_out_of_window) | dat |

### S08 - Timestamp o tuong lai

Tan cong: gui request ky voi gio o tuong lai

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| timestamp tuong lai +61 giay | 401 (log: timestamp_out_of_window) | 401 (log: timestamp_out_of_window) | dat |
| timestamp tuong lai +1 gio | 401 (log: timestamp_out_of_window) | 401 (log: timestamp_out_of_window) | dat |

### S09 - Bien cua so thoi gian W = 60s

Tan cong: thu dung ranh gioi +-W va +-(W+1)

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| lech -60 giay | 201 | 201 | dat |
| lech +60 giay | 201 | 201 | dat |
| lech -61 giay | 401 (log: timestamp_out_of_window) | 401 (log: timestamp_out_of_window) | dat |
| lech +61 giay | 401 (log: timestamp_out_of_window) | 401 (log: timestamp_out_of_window) | dat |

### S10 - Tre mang

Tan cong: request toi cham dung W va W+1 giay

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| request toi sau dung 60 giay | 201 | 201 | dat |
| request toi sau 61 giay | 401 (log: timestamp_out_of_window) | 401 (log: timestamp_out_of_window) | dat |

### S11 - Lech dong ho cong don voi tre mang

Tan cong: bang 12 ca trong 05_TestData/skew_cases.json

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| khong lech, khong tre | 201 | 201 | dat |
| client cham dung W | 201 | 201 | dat |
| client cham W+1 | 401 (log: timestamp_out_of_window) | 401 (log: timestamp_out_of_window) | dat |
| client nhanh dung W | 201 | 201 | dat |
| client nhanh W+1 | 401 (log: timestamp_out_of_window) | 401 (log: timestamp_out_of_window) | dat |
| tre mang dung W | 201 | 201 | dat |
| tre mang W+1 | 401 (log: timestamp_out_of_window) | 401 (log: timestamp_out_of_window) | dat |
| client cham 40s, tre 25s (cong don, d=65) | 401 (log: timestamp_out_of_window) | 401 (log: timestamp_out_of_window) | dat |
| client cham 30s, tre 40s (cong don, d=70) | 401 (log: timestamp_out_of_window) | 401 (log: timestamp_out_of_window) | dat |
| client nhanh 30s, tre 40s (bu tru, d=10) | 201 | 201 | dat |
| client cham 20s, tre 40s (d=60, sat bien) | 201 | 201 | dat |
| client cham 20s, tre 41s (d=61, vua qua bien) | 401 (log: timestamp_out_of_window) | 401 (log: timestamp_out_of_window) | dat |

### S12 - key_id khong ton tai

Tan cong: dung key_id tu nghi ra

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| key_id khong ton tai | 401 (log: unknown_key) | 401 (log: unknown_key) | dat |

### S13 - Khoa da bi thu hoi

Tan cong: client bi thu hoi khoa khi server dang chay

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| bob truoc khi bi thu hoi | 201 | 201 | dat |
| bob sau khi bi thu hoi | 401 (log: revoked_key) | 401 (log: revoked_key) | dat |
| alice khong bi anh huong | 201 | 201 | dat |

### S14 - Ky bang khoa cua nguoi khac

Tan cong: gia danh bob bang khoa cua alice

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| ky bang khoa cua alice, khai key_id cua bob | 401 (log: bad_signature) | 401 (log: bad_signature) | dat |
| doan khoa 32 byte toan so 0 | 401 (log: bad_signature) | 401 (log: bad_signature) | dat |

### S15 - Chu ky sai dinh dang hoac sai gia tri

Tan cong: cat ngan, viet hoa, khong phai hex, sai 1 ky tu

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| cat ngan con 63 ky tu | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |
| them 1 ky tu (65) | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |
| viet HOA | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |
| khong phai hex | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |
| rong | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |
| dung do dai, sai 1 ky tu | 401 (log: bad_signature) | 401 (log: bad_signature) | dat |

### S16 - Thieu header xac thuc

Tan cong: bo tung header, doi version, khong gui gi

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| thieu X-Auth-Version | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |
| thieu X-Key-Id | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |
| thieu X-Timestamp | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |
| thieu X-Nonce | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |
| thieu X-Signature | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |
| X-Auth-Version = 2 | 401 (log: unsupported_version) | 401 (log: unsupported_version) | dat |
| khong co header nao | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |

### S17 - Cung nonce, khac client

Tan cong: alice va bob trung nonce

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| alice dung nonce N | 201 | 201 | dat |
| bob dung cung nonce N | 201 | 201 | dat |
| alice dung lai nonce N | 401 (log: replay) | 401 (log: replay) | dat |

### S18 - Ranh gioi mo ho path/query/body

Tan cong: dich chuyen ky tu giua cac thanh phan sao cho noi lai giong nhau

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| chuyen '&b=2' tu query sang body | 401 (log: bad_signature) | 401 (log: bad_signature) | dat |
| %2F doi thanh '/' that | 401 (log: bad_signature) | 401 (log: bad_signature) | dat |
| '?' doi thanh %3F (query thanh path) | 401 (log: bad_signature) | 401 (log: bad_signature) | dat |

### S19 - Nonce het han roi gui lai

Tan cong: doi qua 2W de nonce store quen, roi phat lai

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| lan 1 (hop le) | 201 | 201 | dat |
| gui lai sau khi nonce het han (2W+1 giay) | 401 (log: timestamp_out_of_window) | 401 (log: timestamp_out_of_window) | dat |
| nonce store da giai phong ban ghi | 0 | 0 | dat |

### S20 - Doc giao dich cua client khac

Tan cong: bob doan payment_id cua alice

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| alice doc giao dich cua alice | 200 | 200 | dat |
| bob doc giao dich cua alice | 404 | 404 | dat |

### S21 - Body qua lon

Tan cong: gui body 20 KB de bat server ham tot CPU

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| body 20 KB (gioi han 16 KiB) | 413 | 413 | dat |

### S22 - Phan hoi 401 khong lo ly do

Tan cong: so sanh phan hoi cua 5 nguyen nhan loi khac nhau

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| 5 nguyen nhan khac nhau, ly do rieng trong log | 5 | 5 | dat |
| so dang phan hoi khac nhau ma client thay (status, body, Content-Type) | 1 | 1 | dat |

### S23 - Lam day nonce store

Tan cong: 200 request chu ky bia voi nonce moi

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| 200 request chu ky bia deu bi tu choi, so nonce da ghi | 0 | 0 | dat |
| request hop le van duoc nhan sau do | 201 | 201 | dat |

### S24 - Gia tri header rac

Tan cong: key_id dai/path traversal, timestamp la, nonce sai dinh dang

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| X-Key-Id = aaaaaaaaaa...(1000 ky tu) | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |
| X-Key-Id = ../../etc/passwd | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |
| X-Key-Id = alice;drop | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |
| X-Timestamp = 01700000000 | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |
| X-Timestamp = -1 | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |
| X-Timestamp = 1e9 | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |
| X-Timestamp = 99999999999999999999 | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |
| X-Timestamp = 0x10 | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |
| X-Nonce = AAAAAAAAAA...(32 ky tu) | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |
| X-Nonce = aaaaaaaaaa...(31 ky tu) | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |
| X-Nonce = gggggggggg...(32 ky tu) | 401 (log: malformed_header) | 401 (log: malformed_header) | dat |

### S25 - Lam moi request cu bat duoc

Tan cong: sua X-Timestamp hoac X-Nonce cua request da bat

| Buoc | Mong doi | Thuc te | |
|---|---|---|---|
| request da bat duoc, qua han 1000 giay | 401 (log: timestamp_out_of_window) | 401 (log: timestamp_out_of_window) | dat |
| sua X-Timestamp thanh hien tai de qua mat | 401 (log: bad_signature) | 401 (log: bad_signature) | dat |
| request moi hop le (de lay mau) | 201 | 201 | dat |
| phat lai nhung doi X-Nonce de ne replay | 401 (log: bad_signature) | 401 (log: bad_signature) | dat |
