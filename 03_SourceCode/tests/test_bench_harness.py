import json
import os

from bench.harness import Recorder, run_repeats, write_environment


def test_run_repeats_warmup_not_counted():
    calls = []
    out = run_repeats(lambda i: calls.append(i) or i, repeats=30, warmup=3)
    assert len(out) == 30            # đủ 30 lần lặp
    assert len(calls) == 33          # 3 warm-up + 30 lần đo
    assert out[0] == 0 and out[-1] == 29


def test_summary_mean_and_sample_std():
    rec = Recorder()
    rec.add("e", "c", "m", "ms", [1.0, 2.0, 3.0, 4.0])
    row = rec.summary()[0]
    assert row["n"] == 4
    assert row["mean"] == 2.5
    assert abs(row["std"] - 1.2909944) < 1e-6   # độ lệch chuẩn mẫu (chia n-1)


def test_write_files(tmp_path):
    rec = Recorder()
    rec.add("e", "c", "m", "ms", [1.0, 2.0])
    rec.write(str(tmp_path))
    write_environment(str(tmp_path), {"seed": 21})
    assert (tmp_path / "raw.csv").exists()
    assert (tmp_path / "summary.csv").exists()
    env = json.loads((tmp_path / "environment.json").read_text(encoding="utf-8"))
    assert env["parameters"]["seed"] == 21
    assert env["python"].startswith(("3.12", "3.13", "3.14"))
