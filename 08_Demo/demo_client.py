"""Demo client gọi API thanh toán qua HTTP để kiểm tra request hợp lệ và các tình huống tấn công."""
import json
import os
import sys
import time
import requests

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.join(ROOT_DIR, "03_SourceCode")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from client.client import ApiClient
from hmacauth import sign_request


def load_keys(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return {item["key_id"]: bytes.fromhex(item["key"]) for item in data.get("keys", [])}


def main():
    if len(sys.argv) < 2:
        print("Cach dung: python 08_Demo/demo_client.py 03_SourceCode/keys/keys.json [base_url]")
        sys.exit(1)

    keys_path = sys.argv[1]
    base_url = (sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:8000").rstrip("/")
    keys = load_keys(keys_path)

    key_a = keys["client-a"]
    key_b = keys["client-b"]
    client_a = ApiClient(base_url, "client-a", key_a)

    print("== 1. Request hop le ==")
    r1 = client_a.create_payment("acc-1", "acc-2", 150000)
    print(f"POST /payments (client-a, 150000 VND)       -> HTTP {r1.status_code} {r1.text.strip()}")
    if r1.status_code == 201:
        pid = r1.json()["payment_id"]
        r2 = client_a.get_payment(pid)
        print(f"GET /payments/{pid} -> HTTP {r2.status_code} {r2.text.strip()}")

    print("== 2. Ke tan cong bat duoc request va gui lai ==")
    body_orig = json.dumps({"from": "acc-1", "to": "acc-2", "amount": 150000, "currency": "VND"}, separators=(",", ":")).encode()
    hdrs = sign_request("client-a", key_a, "POST", "/payments", body_orig, timestamp=int(time.time()))
    hdrs["Content-Type"] = "application/json"
    r_ok = requests.post(base_url + "/payments", headers=hdrs, data=body_orig, timeout=5)
    print(f"Gui request goc (lan 1)                   -> HTTP {r_ok.status_code} {r_ok.text.strip()}")
    r_rep = requests.post(base_url + "/payments", headers=hdrs, data=body_orig, timeout=5)
    print(f"Replay nguyen xi (lan 2)                  -> HTTP {r_rep.status_code} {r_rep.text.strip()}")

    print("== 3. Sua body nhung giu chu ky cu ==")
    body_tampered = json.dumps({"from": "acc-1", "to": "acc-2", "amount": 15000000, "currency": "VND"}, separators=(",", ":")).encode()
    r_tamp = requests.post(base_url + "/payments", headers=hdrs, data=body_tampered, timeout=5)
    print(f"Doi amount 150000 -> 15000000             -> HTTP {r_tamp.status_code} {r_tamp.text.strip()}")

    print("== 4. Ky bang khoa sai / timestamp cu / thieu header ==")
    hdrs_wrong_key = sign_request("client-a", key_b, "POST", "/payments", body_orig, timestamp=int(time.time()))
    hdrs_wrong_key["Content-Type"] = "application/json"
    r_wk = requests.post(base_url + "/payments", headers=hdrs_wrong_key, data=body_orig, timeout=5)
    print(f"client-a ky bang khoa cua client-b        -> HTTP {r_wk.status_code} {r_wk.text.strip()}")

    r_old = client_a.create_payment("acc-1", "acc-2", 150000, timestamp=int(time.time()) - 600)
    print(f"Timestamp lui 10 phut                     -> HTTP {r_old.status_code} {r_old.text.strip()}")

    hdrs_missing = dict(hdrs)
    hdrs_missing.pop("X-Signature", None)
    r_miss = requests.post(base_url + "/payments", headers=hdrs_missing, data=body_orig, timeout=5)
    print(f"Thieu header xac thuc                     -> HTTP {r_miss.status_code} {r_miss.text.strip()}")


if __name__ == "__main__":
    main()