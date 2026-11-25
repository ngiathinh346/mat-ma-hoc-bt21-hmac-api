"""Sinh khóa cho các client rồi ghi ra file (dùng cho thí nghiệm, nhóm tự sinh).

    python -m server.keygen keys/keys.json client-a client-b

Khóa là 32 byte ngẫu nhiên từ CSPRNG. Chỉ in key_id, KHÔNG in khóa ra màn hình.
Tạo mới hoặc thêm vào file có sẵn. File khóa nằm trong keys/ (đã gitignore).
"""
import argparse
import os
import sys

from hmacauth import generate_key

from .key_store import InMemoryKeyStore, KeyStoreError


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Sinh khóa HMAC cho client")
    p.add_argument("path", help="file khóa JSON (tạo nếu chưa có)")
    p.add_argument("key_ids", nargs="+", help="các key_id cần cấp khóa")
    args = p.parse_args(argv)
    try:
        if os.path.exists(args.path):
            store = InMemoryKeyStore.from_file(args.path)
        else:
            os.makedirs(os.path.dirname(os.path.abspath(args.path)), exist_ok=True)
            store = InMemoryKeyStore(args.path)
        for key_id in args.key_ids:
            store.add(key_id, generate_key())
            print("đã cấp khóa cho", key_id)
    except KeyStoreError as exc:
        print("lỗi:", exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
