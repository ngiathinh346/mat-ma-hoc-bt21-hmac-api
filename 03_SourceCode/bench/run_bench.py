"""Chạy benchmark và xuất CSV vào 06_ExperimentalResults/.

Chạy từ thư mục 03_SourceCode:
    python -m bench.run_bench --quick     # thử nhanh, số liệu KHÔNG dùng cho báo cáo
    python -m bench.run_bench             # đo thật, 30 lần lặp

Đo trên hệ thống THẬT của nhóm (hmacauth, server.key_store, server.nonce_store),
dùng đồng hồ giả nên không phải chờ thời gian thật.

E1 false_reject : tỷ lệ từ chối nhầm client hợp lệ theo cửa sổ W (MÔ PHỎNG)
E2 nonce_store  : (a) kích thước trạng thái theo W, (b) throughput theo số nonce đang giữ
E3 body_size    : độ trễ xác minh theo kích thước body
E4 replay       : tỷ lệ chặn replay (tuần tự và đồng thời)
"""
import argparse
import os
import random
import threading
import time
import tracemalloc
from collections import Counter

from hmacauth import HEADER_NONCE, verify_request

from .harness import Recorder, run_repeats, write_environment
from .support import KEY_ID, T0, FakeClock, make_request, new_key_store, new_nonce_store

BODY = b'{"from":"ACC-001","to":"ACC-002","amount":1,"currency":"VND"}'
OUT = os.path.join(os.path.dirname(__file__), "..", "..", "06_ExperimentalResults")


def sanity_check(ks, key):
    """verify_request nuốt ngoại lệ, nên phải tự kiểm tra trước khi đo."""
    store = new_nonce_store(FakeClock(T0))
    req = make_request(key, BODY, T0)
    first = verify_request(req, ks, store, T0, 60)
    assert first.ok, f"Request hợp lệ bị từ chối ({first.reason}). Kiểm tra lại cách gọi hàm."
    second = verify_request(req, ks, store, T0, 60)
    assert not second.ok and second.reason == "replay", "Replay không bị chặn."


# ---------------------------------------------------------------- E1
def e1_false_reject(rec, a, ks, key):
    """Lệch đồng hồ ~ Normal(0, sigma), trễ mạng ~ Exponential(mean). Hai tham số này là GIẢ ĐỊNH."""
    for w in a.windows:
        def one(i, w=w):
            rng = random.Random(a.seed * 1000 + i)   # cùng i thì cùng chuỗi ngẫu nhiên giữa các W
            store = new_nonce_store(FakeClock(T0))
            rejected = 0
            for _ in range(a.requests):
                skew = round(rng.gauss(0, a.skew_sigma))          # đồng hồ client lệch (giây)
                delay = round(rng.expovariate(1 / a.delay_mean))  # trễ mạng (giây)
                req = make_request(key, BODY, T0 + skew)
                if not verify_request(req, ks, store, T0 + delay, w).ok:
                    rejected += 1
            return 100.0 * rejected / a.requests
        rec.add("false_reject", f"W={w}s", "false_reject_rate", "%",
                run_repeats(one, a.repeats, a.warmup))


# ---------------------------------------------------------------- E2
def _arrivals_in_one_second(rng, rate):
    """Số request đến trong 1 giây, quá trình Poisson với tốc độ `rate` request/giây."""
    n, t = 0, rng.expovariate(rate)
    while t < 1.0:
        n += 1
        t += rng.expovariate(rate)
    return n


def e2_nonce_store(rec, a, ks, key):
    # (a) Trạng thái ở chế độ ổn định theo W: kỳ vọng số nonce còn hạn ~ tốc độ x 2W.
    for w in a.windows:
        def state(i, w=w):
            rng = random.Random(a.seed * 1000 + i)
            clock = FakeClock(T0)
            tracemalloc.start()
            base = tracemalloc.get_traced_memory()[0]
            store = new_nonce_store(clock)
            for _ in range(2 * w + 60):                 # chạy quá 2W giây để vào chế độ ổn định
                for _ in range(_arrivals_in_one_second(rng, a.rate)):
                    store.check_and_add(KEY_ID, f"{rng.getrandbits(128):032x}", 2 * w)
                clock.advance(1)
            live = len(store)                           # __len__ đã dọn nonce hết hạn
            kib = (tracemalloc.get_traced_memory()[0] - base) / 1024
            tracemalloc.stop()
            return live, kib
        out = run_repeats(state, a.repeats, a.warmup)
        rec.add("nonce_store", f"W={w}s", "live_nonces", "nonce", [o[0] for o in out])
        rec.add("nonce_store", f"W={w}s", "state_memory", "KiB", [o[1] for o in out])

    # (b) Throughput của verify_request theo số nonce đang nằm trong store.
    reqs = [make_request(key, BODY, T0) for _ in range(a.requests)]   # ký trước, không tính giờ
    for label, size in (("S=0", 0), ("S=10k", 10_000), ("S=100k", 100_000)):
        def tput(i, size=size):
            store = new_nonce_store(FakeClock(T0))
            for j in range(size):
                store.check_and_add(KEY_ID, f"pre{j}", 120)   # nạp sẵn, không tính giờ
            start = time.perf_counter()
            ok = sum(verify_request(r, ks, store, T0, 60).ok for r in reqs)
            elapsed = time.perf_counter() - start
            assert ok == len(reqs), f"chỉ {ok}/{len(reqs)} request hợp lệ được nhận"
            return len(reqs) / elapsed
        rec.add("nonce_store", label, "throughput", "request/s",
                run_repeats(tput, a.repeats, a.warmup))


# ---------------------------------------------------------------- E3
def e3_body_size(rec, a, ks, key):
    for label, size in (("1KB", 1024), ("100KB", 100 * 1024), ("1MB", 1024 * 1024)):
        body = os.urandom(size)
        n = max(5, min(200, (4 * 1024 * 1024) // size))
        reqs = [make_request(key, body, T0) for _ in range(n)]       # ký trước, không tính giờ

        def one(i, reqs=reqs):
            store = new_nonce_store(FakeClock(T0))
            start = time.perf_counter()
            for r in reqs:
                verify_request(r, ks, store, T0, 60)
            return (time.perf_counter() - start) * 1000.0 / len(reqs)
        rec.add("body_size", label, "verify_latency", "ms",
                run_repeats(one, a.repeats, a.warmup))


# ---------------------------------------------------------------- E4
def e4_replay(rec, a, ks, key):
    n = max(50, a.requests // 10)
    w = 60

    def one(i):
        clock = FakeClock(T0)
        store = new_nonce_store(clock)
        reqs = [make_request(key, BODY, T0) for _ in range(n)]
        assert sum(verify_request(r, ks, store, clock(), w).ok for r in reqs) == n

        # 1) replay TRONG cửa sổ: phải bị chặn bởi nonce store (lý do "replay")
        clock.set(T0 + 10)
        in_win = Counter(verify_request(r, ks, store, clock(), w).reason for r in reqs)

        # 2) replay SAU 2W: nonce store đã quên, nhưng timestamp quá cũ nên vẫn bị chặn
        clock.set(T0 + 2 * w + 1)
        after = Counter(verify_request(r, ks, store, clock(), w).reason for r in reqs)
        forgotten = sum(store.check_and_add(KEY_ID, r.headers[HEADER_NONCE], 2 * w) for r in reqs)

        # 3) replay ĐỒNG THỜI: 8 luồng cùng gửi một request mới, chỉ được 1 request qua
        clock.set(T0 + 10)
        fresh = make_request(key, BODY, clock())
        results, barrier = [], threading.Barrier(8)

        def worker():
            barrier.wait()
            results.append(verify_request(fresh, ks, store, clock(), w))

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return (100.0 * in_win["replay"] / n,
                100.0 * after["timestamp_out_of_window"] / n,
                100.0 * forgotten / n,
                sum(r.ok for r in results),
                sum(r.reason == "internal_error" for r in results))

    out = run_repeats(one, a.repeats, a.warmup)
    rec.add("replay", "W=60s", "replay_block_rate_in_window", "%", [o[0] for o in out])
    rec.add("replay", "W=60s", "replay_block_rate_after_2W", "%", [o[1] for o in out])
    rec.add("replay", "W=60s", "nonce_forgotten_after_2W", "%", [o[2] for o in out])
    rec.add("replay", "W=60s", "concurrent_accepted", "request", [o[3] for o in out])
    rec.add("replay", "W=60s", "concurrent_internal_errors", "request", [o[4] for o in out])


def main():
    p = argparse.ArgumentParser(description="Benchmark xác thực HMAC")
    p.add_argument("--repeats", type=int, default=30)
    p.add_argument("--warmup", type=int, default=3)
    p.add_argument("--requests", type=int, default=2000)
    p.add_argument("--windows", type=int, nargs="+", default=[30, 60, 120, 300])
    p.add_argument("--skew-sigma", type=float, default=20.0)
    p.add_argument("--delay-mean", type=float, default=5.0)
    p.add_argument("--rate", type=float, default=10.0, help="request/giây cho phép đo trạng thái E2")
    p.add_argument("--seed", type=int, default=21)
    p.add_argument("--quick", action="store_true")
    a = p.parse_args()
    if a.quick:
        a.repeats, a.warmup, a.requests = 5, 1, 300

    ks, key = new_key_store()
    sanity_check(ks, key)

    rec = Recorder()
    for fn in (e1_false_reject, e2_nonce_store, e3_body_size, e4_replay):
        print("Đang đo:", fn.__name__, flush=True)
        fn(rec, a, ks, key)

    out = os.path.abspath(OUT)
    rec.write(out)
    write_environment(out, vars(a))
    print(f"\nĐã ghi raw.csv, summary.csv, environment.json vào {out}\n")
    for r in rec.summary():
        print(f"{r['experiment']:<13}{r['config']:<9}{r['metric']:<30}"
              f"{r['mean']:>14.4f} ± {r['std']:.4f} {r['unit']}")
    if a.repeats < 30:
        print("\nLưu ý: dưới 30 lần lặp, chỉ chạy thử, KHÔNG dùng cho báo cáo.")


if __name__ == "__main__":
    main()