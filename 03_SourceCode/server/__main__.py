"""Chạy server: python -m server --keys keys/keys.json [--host 127.0.0.1] [--port 8000] [--window 60]

Sinh khóa trước bằng: python -m server.keygen keys/keys.json client-a
"""
import argparse
import logging
import sys

from hmacauth import DEFAULT_WINDOW

from .app import create_app
from .key_store import InMemoryKeyStore, KeyStoreError
from .nonce_store import NonceStore


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Server API thanh toán xác thực HMAC-SHA-256")
    p.add_argument("--keys", required=True, help="file khóa JSON (xem server.keygen)")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--window", type=float, default=DEFAULT_WINDOW, help="cửa sổ W (giây)")
    args = p.parse_args(argv)
    if args.window <= 0:
        p.error("--window phải dương")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        keys = InMemoryKeyStore.from_file(args.keys)
    except KeyStoreError as exc:
        print("lỗi:", exc, file=sys.stderr)
        return 1
    app = create_app(keys, NonceStore(), window=args.window)
    app.run(host=args.host, port=args.port, threaded=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
