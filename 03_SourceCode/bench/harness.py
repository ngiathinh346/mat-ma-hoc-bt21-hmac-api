"""Khung đo: warm-up, lặp lại, thống kê, ghi môi trường, xuất CSV."""
import csv, json, os, platform, statistics, sys
from importlib import metadata

RAW_COLS = ["experiment", "config", "metric", "unit", "repeat", "value"]
SUM_COLS = ["experiment", "config", "metric", "unit", "n", "mean", "std", "min", "max"]


def run_repeats(fn, repeats=30, warmup=3):
    """Chạy fn(i) 'warmup' lần (bỏ kết quả) rồi 'repeats' lần (giữ kết quả)."""
    for i in range(warmup):
        fn(-1 - i)
    return [fn(i) for i in range(repeats)]


class Recorder:
    def __init__(self):
        self.rows = []

    def add(self, experiment, config, metric, unit, values):
        for i, v in enumerate(values):
            self.rows.append(dict(experiment=experiment, config=config,
                                  metric=metric, unit=unit, repeat=i, value=v))

    def summary(self):
        groups = {}
        for r in self.rows:
            key = (r["experiment"], r["config"], r["metric"], r["unit"])
            groups.setdefault(key, []).append(r["value"])
        out = []
        for (e, c, m, u), vals in groups.items():
            out.append(dict(experiment=e, config=c, metric=m, unit=u, n=len(vals),
                            mean=statistics.fmean(vals),
                            std=statistics.stdev(vals) if len(vals) > 1 else 0.0,
                            min=min(vals), max=max(vals)))
        return out

    def write(self, out_dir):
        os.makedirs(out_dir, exist_ok=True)
        for name, cols, rows in (("raw.csv", RAW_COLS, self.rows),
                                 ("summary.csv", SUM_COLS, self.summary())):
            with open(os.path.join(out_dir, name), "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=cols)
                w.writeheader()
                w.writerows(rows)


def write_environment(out_dir, params):
    import psutil
    info = {
        "os": platform.platform(), "machine": platform.machine(),
        "python": sys.version.split()[0],
        "cpu_physical_cores": psutil.cpu_count(logical=False),
        "cpu_logical_cores": psutil.cpu_count(logical=True),
        "ram_total_gb": round(psutil.virtual_memory().total / 2**30, 2),
        "parameters": params,
        "libraries": {},
    }
    for lib in ("flask", "requests", "psutil", "pandas", "matplotlib", "pytest"):
        try:
            info["libraries"][lib] = metadata.version(lib)
        except metadata.PackageNotFoundError:
            info["libraries"][lib] = None
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "environment.json"), "w", encoding="utf-8") as f:
        json.dump(info, f, indent=2, ensure_ascii=False)