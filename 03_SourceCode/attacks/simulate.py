"""Mô phỏng tấn công vào hệ thống thật của nhóm (vai trò 3, Issue #10).

    cd 03_SourceCode
    python -m attacks.simulate                      # chạy cả bộ
    python -m attacks.simulate --only S06 S13       # chạy riêng vài kịch bản (để quay demo)
    python -m attacks.simulate --markdown ../05_TestData/attack_results.md

Mỗi kịch bản dựng một server thật trên 127.0.0.1 (cổng ngẫu nhiên, tự tắt khi xong), gửi
request qua HTTP và in ba dòng: Mong doi / Thuc te / Ket qua. Lý do từ chối chi tiết lấy
từ log nội bộ của server, vì client chỉ nhận đúng một phản hồi 401 chung.
Thoát với mã 1 nếu có kịch bản không đạt.
"""
import argparse
import sys
from typing import List

from .scenarios import SCENARIOS, Check, run_scenario


def _print_scenario(sc, checks: List[Check], passed: bool) -> None:
    print("[%s] %s" % (sc.id, sc.title))
    print("  Tan cong : %s" % sc.attack)
    print("  Mong doi :")
    for c in checks:
        print("    - %s -> %s" % (c.label, c.expected))
    print("  Thuc te  :")
    for c in checks:
        print("    - %s -> %s%s" % (c.label, c.actual, "" if c.ok else "   <-- LECH"))
    print("  Ket qua  : %s" % ("DAT" if passed else "KHONG DAT"))
    print()


def _markdown(rows) -> str:
    out = ["# Ket qua mo phong tan cong (vai tro 3)", "",
           "Sinh tu `python -m attacks.simulate`. Cot Thuc te la ma HTTP client nhan duoc kem ly do trong log noi bo cua server (client khong bao gio thay ly do).", "",
           "| ID | Kich ban | So kiem tra | Ket qua |", "|---|---|---|---|"]
    for sc, checks, passed in rows:
        out.append("| %s | %s | %d | %s |" % (sc.id, sc.title, len(checks), "DAT" if passed else "KHONG DAT"))
    out += ["", "## Chi tiet", ""]
    for sc, checks, passed in rows:
        out += ["### %s - %s" % (sc.id, sc.title), "", "Tan cong: %s" % sc.attack, "",
                "| Buoc | Mong doi | Thuc te | |", "|---|---|---|---|"]
        for c in checks:
            out.append("| %s | %s | %s | %s |" % (c.label, c.expected, c.actual, "dat" if c.ok else "LECH"))
        out.append("")
    return "\n".join(out)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Mo phong tan cong HMAC API")
    p.add_argument("--only", nargs="+", metavar="ID", help="chi chay cac kich ban nay, vi du S06 S13")
    p.add_argument("--markdown", metavar="FILE", help="ghi bang ket qua ra file Markdown")
    args = p.parse_args(argv)

    chosen = [s for s in SCENARIOS if not args.only or s.id in {i.upper() for i in args.only}]
    if not chosen:
        p.error("khong co kich ban nao khop --only")

    rows = []
    for sc in chosen:
        checks = run_scenario(sc)
        passed = bool(checks) and all(c.ok for c in checks)
        _print_scenario(sc, checks, passed)
        rows.append((sc, checks, passed))

    good = sum(1 for _, _, ok in rows if ok)
    print("TONG KET: %d/%d kich ban DAT" % (good, len(rows)))
    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8", newline="\n") as f:
            f.write(_markdown(rows))
        print("Da ghi bang ket qua:", args.markdown)
    return 0 if good == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
