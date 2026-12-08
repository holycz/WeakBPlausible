"""Run the 14-case panel with the OpenHands agent (DeepSeek-V4-Flash only).

This is the agent axis counterpart of case_intake_model_v02: same 14 frozen
cases, same prompt text, same 1800 s per-slot budget, same deliverable contract
(`fixed.<ext>`), same 3 repetitions.  The only varied factor is the agent.

Tool policy: file_editor / glob / grep only.  This matches the opencode panel,
which allowed read/glob/grep/edit and denied shell, MCP, plugins and skills.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import shutil
from subprocess import TimeoutExpired, run
from time import monotonic

ROOT = Path(__file__).resolve().parent
OH_PYTHON = os.environ.get(
    "OH_PYTHON", str(Path.home() / ".local/share/uv/tools/openhands/bin/python")
)
AGENT = {
    "agent": "openhands",
    "agent_version": "OpenHands SDK v1.21.0",
    "tools": ["file_editor", "glob", "grep"],
}
MODEL_CODE = "deepseek"
LITELLM_MODEL = os.environ.get("SAFE2MERGE_OPENHANDS_MODEL", "")
GATEWAY_ID = LITELLM_MODEL
MODEL_ENDPOINT = os.environ.get("SAFE2MERGE_OPENHANDS_BASE_URL", "")
MODEL_KEY = os.environ.get("SAFE2MERGE_OPENHANDS_API_KEY", "")
MODEL_LABEL = "DeepSeek-V4-Flash-0731"
PROXY_KEYS = (
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
)


def build_prompt(case, model_code, rep, fixed):
    # Share the OpenCode task wording across the two agent configurations.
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


def clean_env() -> dict:
    env = {key: value for key, value in os.environ.items() if key not in PROXY_KEYS}
    env.update(
        {
            "NO_PROXY": "127.0.0.1,localhost",
            "no_proxy": "127.0.0.1,localhost",
            "LLM_MODEL": LITELLM_MODEL,
            "LLM_BASE_URL": MODEL_ENDPOINT,
            "LLM_API_KEY": MODEL_KEY,
            "OPENHANDS_SUPPRESS_BANNER": "1",
            "LITELLM_LOCAL_MODEL_COST_MAP": "True",
            "PYTHONUNBUFFERED": "1",
        }
    )
    return env


def collect_events(slot: Path, destination: Path) -> int:
    files = sorted(slot.glob(".oh/*/events/event-*.json"))
    with destination.open("w") as out:
        for path in files:
            out.write(path.read_text().strip() + "\n")
    return len(files)


def launch(job, budget=1800):
    case, rep = job
    sid = f"{AGENT['agent']}__{case['case_key']}__rep{rep}"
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
    prompt = build_prompt(case, AGENT["agent"], rep, fixed)
    prompt_path = slot / "prompt.txt"
    prompt_path.write_text(prompt)
    (slot / "agent_manifest.json").write_text(
        json.dumps(
            {
                **AGENT,
                "model": MODEL_LABEL,
                "request_id": GATEWAY_ID,
                "llm_model": LITELLM_MODEL,
                "base_url": MODEL_ENDPOINT,
                "budget_seconds": budget,
                "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
            },
            indent=2,
        )
        + "\n"
    )

    begin = monotonic()
    try:
        proc = run(
            [OH_PYTHON, str(ROOT / "oh_worker.py"), str(slot), str(prompt_path), str(fixed)],
            cwd=slot,
            env=clean_env(),
            capture_output=True,
            text=True,
            timeout=budget,
        )
        stdout, stderr, ret = proc.stdout, proc.stderr, proc.returncode
        deadline = False
    except TimeoutExpired as exc:
        stdout = (exc.stdout or b"").decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = (exc.stderr or b"").decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        ret = None
        deadline = True

    logs = ROOT / "logs"
    logs.mkdir(exist_ok=True)
    (logs / f"{sid}.stdout.txt").write_text(stdout)
    (logs / f"{sid}.stderr.txt").write_text(stderr)
    event_count = collect_events(slot, logs / f"{sid}.events.jsonl")

    generated = fixed.read_bytes() if fixed.exists() else b""
    if deadline:
        status = "TIMEOUT"
    elif generated.strip():
        status = "OK"
    elif ret != 0:
        status = "ERROR"
    else:
        status = "NO_WRITE"

    result = {
        "slot": sid,
        "case_key": case["case_key"],
        "case_id": case["case_id"],
        "repo": case["repo"],
        "rep": rep,
        "agent": AGENT["agent"],
        "agent_version": AGENT["agent_version"],
        "tools": AGENT["tools"],
        "model": MODEL_LABEL,
        "request_id": GATEWAY_ID,
        "llm_model": LITELLM_MODEL,
        "status": status,
        "wall_seconds": round(monotonic() - begin, 2),
        "return_code": ret,
        "fixed_sha256": hashlib.sha256(generated).hexdigest() if generated.strip() else None,
        "fixed_path": str(fixed.relative_to(ROOT)) if generated.strip() else None,
        "event_count": event_count,
        "logs": [
            f"logs/{sid}.stdout.txt",
            f"logs/{sid}.stderr.txt",
            f"logs/{sid}.events.jsonl",
        ],
    }
    result_path.write_text(json.dumps(result, indent=2) + "\n")
    print(sid, status, result["wall_seconds"], flush=True)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--reps", type=int, nargs="+", default=[1, 2, 3])
    parser.add_argument("--cases", nargs="+", default=None)
    parser.add_argument("--budget", type=int, default=1800)
    args = parser.parse_args()
    if not LITELLM_MODEL or not MODEL_ENDPOINT or not MODEL_KEY:
        parser.error("Set SAFE2MERGE_OPENHANDS_MODEL, SAFE2MERGE_OPENHANDS_BASE_URL and SAFE2MERGE_OPENHANDS_API_KEY.")

    cases = json.loads((ROOT / "cases.json").read_text())
    if args.cases:
        cases = [case for case in cases if case["case_key"] in set(args.cases)]
    if not cases:
        raise ValueError("No cases selected")
    for directory in ("results", "logs", "runs"):
        (ROOT / directory).mkdir(exist_ok=True)
    (ROOT / "AGENT_MANIFEST.json").write_text(
        json.dumps(
            {
                **AGENT,
                "model": MODEL_LABEL,
                "request_id": GATEWAY_ID,
                "llm_model": LITELLM_MODEL,
                "base_url": MODEL_ENDPOINT,
                "budget_seconds": args.budget,
                "workers": args.workers,
                "repetitions": args.reps,
                "case_count": len(cases),
                "slots": len(cases) * len(args.reps),
                "python": OH_PYTHON,
            },
            indent=2,
        )
        + "\n"
    )

    jobs = [(case, rep) for rep in args.reps for case in cases]
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        outcomes = list(pool.map(lambda job: launch(job, args.budget), jobs))
    print(f"{len(outcomes)} slot records", flush=True)


if __name__ == "__main__":
    main()
