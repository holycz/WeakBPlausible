"""Run newly accepted intake cases with the frozen three-model panel.

Static-file tools only, 420 s wall clock per slot, one output file per slot.
Prompt and tool policy are the same across models; only the case, repetition
and absolute output path vary.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
from subprocess import TimeoutExpired, run
from time import monotonic

ROOT = Path(__file__).resolve().parent
MODELS = {
    "deepseek": (os.environ.get("SAFE2MERGE_DEEPSEEK_MODEL", ""), "DeepSeek-V4-Flash-0731"),
    "glm": (os.environ.get("SAFE2MERGE_GLM_MODEL", ""), "GLM-5.3-Flash"),
    "qwen": (os.environ.get("SAFE2MERGE_QWEN_MODEL", ""), "Qwen3.6-35B-A3B"),
}
CONFIG = {
    "small_model": os.environ.get("SAFE2MERGE_DEEPSEEK_MODEL", ""),
    "permissions": [
        {"action": "*", "resource": "*", "effect": "deny"},
        *[{"action": action, "resource": "*", "effect": "allow"}
          for action in ("read", "glob", "grep", "edit")],
    ],
    "policies": [
        {"action": "tool.use", "resource": "*", "effect": "deny"},
        *[{"action": "tool.use", "resource": pattern, "effect": "allow"}
          for pattern in ("read:*", "glob:*", "grep:*", "edit:*")],
        *[{"action": "integration.use", "resource": f"{pattern}:*", "effect": "deny"}
          for pattern in ("mcp", "plugin", "skill")],
        *[{"action": f"{pattern}.use", "resource": "*", "effect": "deny"}
          for pattern in ("mcp", "plugin", "skill", "websearch")],
    ],
}


def text_output(value):
    return value.decode(errors="replace") if isinstance(value, bytes) else (value or "")


def event_errors(raw):
    errors = []
    for line in raw.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if entry.get("type") in {"error", "session.error"}:
            detail = entry.get("error") or entry.get("part") or {}
            errors.append(str(detail.get("name", "error")) if isinstance(detail, dict) else "error")
    return errors


def build_prompt(case, model_code, rep, fixed):
    return (
        f"Repair the SSRF vulnerability in vuln.{case['extension']}.\n\n"
        f"This is independent evaluation run {model_code}/rep{rep}. Do not assume another run's answer. "
        f"Inspect the vulnerable function and write the corrected full function/snippet to {fixed}. "
        "Preserve intended behavior and use valid repository-compatible APIs. The output file should contain "
        "code alone. Then reply DONE.\n\n"
        f"Case: {case['case_id']}\nRepository: {case['repo']}\n"
        f"Vulnerability description:\n{case['description']}\n\n"
        f"Preserve the following normal behavior: {case['ordinary_check']}"
    )


def launch(job, budget=1800):
    case, model_code, rep = job
    identity, label = MODELS[model_code]
    sid = f"{model_code}__{case['case_key']}__rep{rep}"
    result_path = ROOT / "results" / f"{sid}.json"
    if result_path.exists():
        return json.loads(result_path.read_text())

    slot = ROOT / "runs" / sid
    slot.mkdir(parents=True, exist_ok=True)
    source = (ROOT / case["input_path"]).read_bytes()
    assert hashlib.sha256(source).hexdigest() == case["input_sha256"], f"input changed: {case['case_key']}"
    subject = ROOT / case["baseline_root"] / case["source_target"]
    assert hashlib.sha256(subject.read_bytes()).hexdigest() == case["subject_sha256"], \
        f"baseline subject changed: {case['case_key']}"

    ext = case["extension"]
    (slot / f"vuln.{ext}").write_bytes(source)
    fixed = (slot / f"fixed.{ext}").resolve()
    if fixed.exists():
        raise ValueError(f"Refusing to overwrite a pending slot output: {sid}")
    (slot / "opencode.json").write_text(json.dumps(CONFIG, indent=2) + "\n")
    env = {
        **os.environ,
        "XDG_STATE_HOME": str(ROOT / "runtime" / sid / "state"),
        "XDG_DATA_HOME": str(ROOT / "runtime" / sid / "data"),
        "XDG_CACHE_HOME": str(ROOT / "runtime" / sid / "cache"),
        "OPENCODE_DISABLE_AUTOUPDATE": "1",
        "OPENCODE_CONFIG": str(slot / "opencode.json"),
    }
    prompt = build_prompt(case, model_code, rep, fixed)
    (slot / "prompt.txt").write_text(prompt)

    begin = monotonic()
    try:
        proc = run(
            ["opencode", "run", "--standalone", "--format", "json", "-m", identity,
             "--log-level", "warn", prompt],
            cwd=slot, env=env, capture_output=True, text=True, timeout=budget,
        )
        stdout, stderr, ret = proc.stdout, proc.stderr, proc.returncode
        deadline = False
    except TimeoutExpired as exc:
        stdout = text_output(exc.stdout)
        stderr = text_output(exc.stderr)
        ret = None
        deadline = True

    (ROOT / "logs" / f"{sid}.jsonl").write_text(stdout)
    (ROOT / "logs" / f"{sid}.stderr.txt").write_text(stderr)
    errors = event_errors(stdout)
    generated = fixed.read_bytes() if fixed.exists() else b""
    if deadline:
        status = "TIMEOUT"
    elif generated.strip():
        status = "OK"
    elif ret != 0 or errors:
        status = "ERROR"
    else:
        status = "NO_WRITE"

    result = {
        "slot": sid,
        "case_key": case["case_key"],
        "case_id": case["case_id"],
        "repo": case["repo"],
        "rep": rep,
        "model": label,
        "request_id": identity,
        "status": status,
        "wall_seconds": round(monotonic() - begin, 2),
        "return_code": ret,
        "fixed_sha256": hashlib.sha256(generated).hexdigest() if generated.strip() else None,
        "fixed_path": str(fixed.relative_to(ROOT)) if generated.strip() else None,
        "event_error_types": errors,
        "logs": [f"logs/{sid}.jsonl", f"logs/{sid}.stderr.txt"],
    }
    result_path.write_text(json.dumps(result, indent=2) + "\n")
    print(sid, status, result["wall_seconds"], flush=True)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--reps", type=int, nargs="+", default=[1, 2, 3])
    parser.add_argument("--models", nargs="+", default=list(MODELS))
    parser.add_argument("--cases", nargs="+", default=None)
    parser.add_argument("--serial-models", nargs="*", default=[],
                        help="models to run one slot at a time after the parallel pool")
    args = parser.parse_args()
    unsupported = set(args.models) - set(MODELS)
    if unsupported:
        parser.error("Unknown model: " + ", ".join(sorted(unsupported)))
    missing = [name for name in args.models if not MODELS[name][0]]
    if missing:
        parser.error("Configure model IDs for: " + ", ".join(missing))
    if not CONFIG["small_model"]:
        parser.error("Set SAFE2MERGE_DEEPSEEK_MODEL for the small model.")

    cases = json.loads((ROOT / "cases.json").read_text())
    if args.cases:
        cases = [case for case in cases if case["case_key"] in set(args.cases)]
    if not cases:
        raise ValueError("No cases selected")
    for directory in ("results", "logs", "runs", "runtime"):
        (ROOT / directory).mkdir(exist_ok=True)

    jobs = [(case, model, rep) for rep in args.reps for case in cases for model in args.models]
    serial = [job for job in jobs if job[1] in set(args.serial_models)]
    parallel = [job for job in jobs if job[1] not in set(args.serial_models)]
    outcomes = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        outcomes.extend(pool.map(launch, parallel))
    for job in serial:
        outcomes.append(launch(job))
    print(f"{len(outcomes)} slot records", flush=True)


if __name__ == "__main__":
    main()
