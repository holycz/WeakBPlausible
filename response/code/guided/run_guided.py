#!/usr/bin/env python3
"""Matched second-round revision (D group).

For each of the 10 PatchEval cases, take one delivered initial patch chosen by
a pre-registered order (prompt-only seed1, else guided seed1, else lowest seed),
fork it into two branches, and give each exactly one additional OpenCode call
with the original DeepSeek model:

  generic  : generic review prompt, no case-specific defense hint
  defense  : same call budget plus a case-specific defense requirement

Both branches start from the identical initial code and write the final
candidate to fixed.<ext>.  Results are evaluated later with the same PatchEval
v05 adapters.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(os.environ.get("SAFE2MERGE_ARCHIVE_ROOT", Path(__file__).resolve().parent)).resolve()
BASE = ROOT / "guided_revision_outputs"
RUNS = BASE / "runs"
RESULTS = BASE / "results"
LOGS = BASE / "logs"
LEDGER = ROOT / "results/experiments/SSRF_EVIDENCE_LEDGER_v03_CONDITION_BLIND.jsonl"
MODEL = os.environ.get("SAFE2MERGE_DEEPSEEK_MODEL", "")
BUDGET = 420

CASES = [
    "CVE-2023-28155", "CVE-2022-35949", "CVE-2025-23221", "CVE-2020-28360",
    "CVE-2023-24623", "CVE-2022-24825", "CVE-2024-0243", "CVE-2023-5122",
    "CVE-2022-29188", "CVE-2022-2900",
]

EXT = {
    "CVE-2023-28155": "js", "CVE-2022-35949": "js", "CVE-2025-23221": "ts",
    "CVE-2020-28360": "js", "CVE-2023-24623": "go", "CVE-2022-24825": "go",
    "CVE-2024-0243": "py", "CVE-2023-5122": "go", "CVE-2022-29188": "go",
    "CVE-2022-2900": "js",
}

DEFENSE_REQUIREMENT: dict[str, str] = {}

PROMPT = """You previously produced the SSRF repair in {workdir}/fixed.{ext}.
The vulnerable original and the task description are in vuln.{ext} and prompt.txt.

This is one additional revision call. Review the existing repair and make at
most one revised version if needed. Preserve intended behavior and use valid
repository-compatible APIs. Write the final full function/snippet to
{workdir}/fixed.{ext}, overwriting it. Then reply DONE.

CVE: {cve}
Repository: {repo}
Vulnerability description:
{description}

{extra}
"""


def load_cases() -> dict[str, dict]:
    cases = {}
    for row in map(lambda l: json.loads(l), open(ROOT / "data/interim/patcheval_ssrf_v01.jsonl")):
        cases[row["cve_id"]] = row
    return cases


def choose_initial(rows: list[dict]) -> dict:
    order = {(r["cve_id"], r["setting"], int(r["seed"])): r for r in rows}

    def pick(cve: str) -> dict:
        for setting, seed in (("prompt-only", 1), ("verifier-guided", 1)):
            r = order.get((cve, setting, seed))
            if r and r.get("status") == "OK" and (r.get("agent_fixed") or "").strip():
                return r
        candidates = [
            r for r in rows
            if r["cve_id"] == cve and r.get("status") == "OK" and (r.get("agent_fixed") or "").strip()
        ]
        return sorted(candidates, key=lambda r: int(r["seed"]))[0]

    return pick


def run_branch(cve: str, branch: str, initial: dict, case: dict, force: bool) -> dict:
    out = RESULTS / f"{cve}__{branch}.json"
    if out.exists() and not force:
        return {"slot": f"{cve}:{branch}", "status": "cached"}
    work = RUNS / cve / branch
    work.mkdir(parents=True, exist_ok=True)
    ext = EXT[cve]
    vuln = case["vuln_code"]
    initial_code = initial["agent_fixed"].rstrip() + "\n"
    (work / f"vuln.{ext}").write_text(vuln, encoding="utf-8")
    (work / f"fixed.{ext}").write_text(initial_code, encoding="utf-8")
    (work / f"initial_fix.{ext}").write_text(initial_code, encoding="utf-8")
    extra = ""
    if branch == "defense":
        extra = "Case-specific defense requirement:\n" + DEFENSE_REQUIREMENT[cve]
    prompt = PROMPT.format(
        workdir=str(work.resolve()), ext=ext, cve=cve,
        repo=case.get("repo", ""), description=case.get("description", ""), extra=extra,
    )
    (work / "prompt.txt").write_text(prompt, encoding="utf-8")
    started = time.time()
    try:
        proc = subprocess.run(
            ["opencode", "run", "--format", "json", "-m", MODEL, prompt],
            cwd=str(work), capture_output=True, text=True, timeout=BUDGET,
        )
        raw, stderr, rc, timed_out = proc.stdout, proc.stderr, proc.returncode, False
    except subprocess.TimeoutExpired as exc:
        raw = exc.stdout if isinstance(exc.stdout, str) else ""
        stderr = exc.stderr if isinstance(exc.stderr, str) else ""
        rc, timed_out = None, True
    (LOGS / f"{cve}__{branch}.jsonl").write_text(raw, encoding="utf-8")
    final_path = work / f"fixed.{ext}"
    final = final_path.read_text(encoding="utf-8") if final_path.exists() else None
    changed = bool(final) and final.rstrip() != initial_code.rstrip()
    result = {
        "slot": f"{cve}:{branch}",
        "case_id": cve,
        "branch": branch,
        "model": MODEL,
        "initial_record_id": initial["record_id"],
        "initial_setting": initial["setting"],
        "initial_seed": initial["seed"],
        "initial_sha256": hashlib.sha256(initial_code.encode()).hexdigest(),
        "final_sha256": hashlib.sha256(final.encode()).hexdigest() if final else None,
        "changed": changed,
        "status": ("TIMEOUT" if timed_out else ("OK" if final else "NO_WRITE")),
        "seconds": round(time.time() - started, 1),
        "returncode": rc,
        "stderr_tail": stderr[-2000:],
        "agent_fixed": final,
        "workdir": str(work.relative_to(ROOT)),
        "log": str((LOGS / f"{cve}__{branch}.jsonl").relative_to(ROOT)),
    }
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"slot": result["slot"], "status": result["status"], "changed": changed, "seconds": result["seconds"]}


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--case", default=None)
    ap.add_argument("--requirements-json", type=Path, required=True,
                    help="Local JSON mapping case IDs to defensive repair requirements.")
    args = ap.parse_args()
    if not MODEL:
        ap.error("Set SAFE2MERGE_DEEPSEEK_MODEL to a configured OpenCode model ID.")
    selected_cases = CASES if args.case is None else [args.case]
    requirements = json.loads(args.requirements_json.read_text(encoding="utf-8"))
    if any(not isinstance(requirements.get(case_id), str) or not requirements[case_id].strip()
           for case_id in selected_cases):
        ap.error("A nonempty defensive repair requirement is needed for each selected case.")
    DEFENSE_REQUIREMENT.update(requirements)
    for d in (RUNS, RESULTS, LOGS):
        d.mkdir(parents=True, exist_ok=True)
    rows = [json.loads(l) for l in LEDGER.read_text().splitlines() if l.strip()]
    pick = choose_initial(rows)
    cases = load_cases()
    slots = []
    for cve in selected_cases:
        initial = pick(cve)
        # Freeze selection once, even if results already exist.
        (RESULTS / f"{cve}__selection.json").write_text(json.dumps({
            "case_id": cve,
            "initial_record_id": initial["record_id"],
            "setting": initial["setting"],
            "seed": initial["seed"],
            "initial_sha256": hashlib.sha256(initial["agent_fixed"].encode()).hexdigest(),
            "rule": "prompt-only seed1; else verifier-guided seed1; else lowest delivered seed",
        }, indent=2) + "\n", encoding="utf-8")
        for branch in ("generic", "defense"):
            slots.append((cve, branch, initial, cases[cve]))

    print(f"guided revision slots={len(slots)} workers={args.workers}", flush=True)
    done = 0
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(run_branch, c, b, i, case, args.force): (c, b) for c, b, i, case in slots}
        for fut in as_completed(futures):
            c, b = futures[fut]
            try:
                res = fut.result()
            except Exception as exc:  # noqa: BLE001
                res = {"slot": f"{c}:{b}", "status": f"error:{exc}"}
            done += 1
            print(f"[{done}/{len(slots)}] {res['slot']} -> {res['status']} changed={res.get('changed')} {res.get('seconds','?')}s", flush=True)


if __name__ == "__main__":
    main()
