"""Apply OpenHands candidates and run the frozen intake checks.

Reuses run_1/evaluate_full.py unchanged, pointing its ROOT at
this directory (shared sources/inputs/controls are symlinks into v02).
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import importlib.util
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
V02 = ROOT.parent / "run_1"
spec = importlib.util.spec_from_file_location("evaluate_full", V02 / "evaluate_full.py")
ev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ev)
ev.ROOT = ROOT


def main() -> int:
    cases = {case["case_key"]: case for case in json.loads((ROOT / "cases.json").read_text())}
    records = [json.loads(path.read_text()) for path in sorted((ROOT / "results").glob("*.json"))]
    overwrite = "--overwrite" in sys.argv
    jobs = []
    for row in records:
        if row["status"] != "OK":
            continue
        out = ROOT / "eval_results" / f"{row['slot']}.json"
        if out.exists() and not overwrite:
            continue
        jobs.append((cases[row["case_key"]], row))
    (ROOT / "eval_results").mkdir(exist_ok=True)
    (ROOT / "eval_logs").mkdir(exist_ok=True)
    workers = 2
    if "--workers" in sys.argv:
        workers = int(sys.argv[sys.argv.index("--workers") + 1])
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(ev.evaluate, case, row): row for case, row in jobs}
        for future in as_completed(futures):
            record = future.result()
            (ROOT / "eval_results" / f"{record['slot']}.json").write_text(
                json.dumps(record, indent=2, ensure_ascii=False) + "\n"
            )
            print(
                record["slot"],
                record["apply_pass"],
                record["build_pass"],
                record["normal_function_pass"],
                record["apply_reason"],
                flush=True,
            )
    print(f"{len(jobs)} candidates evaluated", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
