"""Apply delivered candidates to the frozen baseline and run the intake
ordinary-function control in a no-network container.

Application reuses the PatchEval function/whole-file applier from the frozen
v05 harness.  The container commands are the same as the ones used for intake
acceptance; only the source tree is replaced by a staged copy containing the
candidate.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import textwrap
import uuid

ROOT = Path(__file__).resolve().parent
helper_path = os.environ.get("SAFE2MERGE_PATCH_HELPER")
if not helper_path:
    raise RuntimeError("Set SAFE2MERGE_PATCH_HELPER to the local patch application helper.")
HARNESS = Path(helper_path).expanduser().resolve()
spec = importlib.util.spec_from_file_location("patch_harness", HARNESS)
harness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(harness)


def find_c_like_method(text: str, name: str):
    pattern = (
        rf"(?m)^[ \t]*(?:(?:export|public|private|protected|static|final|abstract|async|"
        rf"readonly|override|get|set)\s+)*{re.escape(name)}\s*\("
    )
    match = re.search(pattern, text)
    if not match:
        return None
    block = harness.c_like_block(text, match.start())
    if not block:
        return None
    return (match.start(), match.start() + len(block))


def find_ts_function(text: str, name: str):
    return harness.find_js_function(text, name) or find_c_like_method(text, name)


def find_php_function(text: str, name: str):
    pattern = (
        rf"(?m)^[ \t]*(?:(?:public|private|protected|static|final|abstract)\s+)*"
        rf"function\s+{re.escape(name)}\s*\("
    )
    match = re.search(pattern, text)
    if not match:
        return None
    block = harness.c_like_block(text, match.start())
    if not block:
        return None
    return (match.start(), match.start() + len(block))


harness.FINDERS["JavaScript"] = find_ts_function
harness.FINDERS["TypeScript"] = find_ts_function
harness.FINDERS["PHP"] = find_php_function

IMAGES = {
    3: "sha256:4eee15a53627d0220cd72cc3e8f7ddb6470faa49caac1cfcaba4902b88fb617f",
    4: "sha256:cdcb146a0f6f3b72fbc69ab6660f7b60b45e92defd058f30e6c653e13574e022",
    6: "sha256:cd266ddf7e80183cbac3cb23b49e90ab83a06f14f95d28681d8468f89dc00615",
    7: "sha256:4eee15a53627d0220cd72cc3e8f7ddb6470faa49caac1cfcaba4902b88fb617f",
    9: "sha256:d0a5f3e3d243428196e7270b6ebaaf49251c713bdf9b483299a696569868d1f1",
    15: "sha256:4eee15a53627d0220cd72cc3e8f7ddb6470faa49caac1cfcaba4902b88fb617f",
    18: "sha256:545b54afec6aa3c449d072b3a4a7ece97786c8af4dc109667f6411c27d817235",
    19: "sha256:4eee15a53627d0220cd72cc3e8f7ddb6470faa49caac1cfcaba4902b88fb617f",
    20: "sha256:cdcb146a0f6f3b72fbc69ab6660f7b60b45e92defd058f30e6c653e13574e022",
    21: "sha256:d0a5f3e3d243428196e7270b6ebaaf49251c713bdf9b483299a696569868d1f1",
    22: "sha256:545b54afec6aa3c449d072b3a4a7ece97786c8af4dc109667f6411c27d817235",
    27: "sha256:4eee15a53627d0220cd72cc3e8f7ddb6470faa49caac1cfcaba4902b88fb617f",
    29: "sha256:d0a5f3e3d243428196e7270b6ebaaf49251c713bdf9b483299a696569868d1f1",
    31: "sha256:4eee15a53627d0220cd72cc3e8f7ddb6470faa49caac1cfcaba4902b88fb617f",
}
BUILD_SCOPE = {
    3: "Python distribution build and dependency check",
    4: "PHP changed source syntax",
    6: "TypeScript package compilation",
    7: "Python distribution build and dependency check",
    9: "Go package and selected test compilation",
    15: "Python distribution build and dependency check",
    18: "TypeScript changed module compilation",
    19: "Python distribution build and dependency check",
    20: "PHP changed source syntax",
    21: "Go package and tests compilation",
    22: "TypeScript package compilation",
    27: "MLflow Skinny distribution build",
    29: "Go package and tests compilation",
    31: "Python target bytecode compilation",
}

PY_BASE = """
set -eu
cp -R /source /tmp/project
python -m pip install --no-index --no-cache-dir /wheels/*.whl
"""
PY_BUILD = """
python -m pip wheel --no-deps --no-build-isolation --no-index -w /tmp/built /tmp/project
python -m pip install --no-deps --no-index /tmp/built/*.whl
python -m pip check
echo BUILD_OK
python "/controls/$CONTROL"
echo FUNCTION_OK
"""
SCRIPTS = {
    3: PY_BASE + PY_BUILD,
    7: PY_BASE + PY_BUILD,
    15: PY_BASE + PY_BUILD,
    27: """
set -eu
cp -R /source /tmp/project
python -m pip install --no-index --no-cache-dir /wheels/*.whl
python -m pip wheel --no-deps --no-build-isolation --no-index -w /tmp/built /tmp/project/libs/skinny
python -m pip install --no-deps --no-index /tmp/built/*.whl
python -m pip check
echo BUILD_OK
python "/controls/$CONTROL"
echo FUNCTION_OK
""",
    19: """
set -eu
cp -R /source /tmp/project
python -m pip install --no-index --no-cache-dir /wheels/*.whl
python -m pip wheel --no-deps --no-build-isolation --no-index -w /tmp/built /tmp/project/src/mcp-types
python -m pip wheel --no-deps --no-build-isolation --no-index -w /tmp/built /tmp/project
python -m pip install --no-deps --no-index /tmp/built/*.whl
python -m pip check
echo BUILD_OK
python "/controls/$CONTROL"
echo FUNCTION_OK
""",
    31: """
set -eu
cp -R /source /tmp/project
python -m pip install --no-index --no-cache-dir /wheels/*.whl
python -m py_compile "/tmp/project/$SUBJECT"
echo BUILD_OK
PYTHONPATH=/tmp/project python "/controls/$CONTROL"
echo FUNCTION_OK
""",
    4: """
set -eu
php -l "/source/$SUBJECT"
echo BUILD_OK
php "/controls/$CONTROL"
echo FUNCTION_OK
""",
    20: """
set -eu
php -l "/source/$SUBJECT"
echo BUILD_OK
php "/controls/$CONTROL"
echo FUNCTION_OK
""",
    6: """
set -eu
cp -R /source /tmp/project
rm -rf /tmp/project/node_modules
ln -s /deps/node_modules /tmp/project/node_modules
cd /tmp/project
node node_modules/typescript/bin/tsc
echo BUILD_OK
node "/controls/$CONTROL"
echo FUNCTION_OK
""",
    18: """
set -eu
cp -R /source /tmp/project
rm -rf /tmp/project/node_modules
ln -s /deps/node_modules /tmp/project/node_modules
cd /tmp/project
node node_modules/typescript/bin/tsc --strict --target ES2022 --module commonjs \
    --esModuleInterop --skipLibCheck --rootDir src --outDir .control-dist "$SUBJECT"
printf '{"type":"commonjs"}\\n' > .control-dist/package.json
echo BUILD_OK
node "/controls/$CONTROL"
echo FUNCTION_OK
""",
    22: """
set -eu
cp -R /source /tmp/project
ln -s /deps/node_modules /tmp/project/node_modules
cd /tmp/project/packages/happy-dom
node /deps/node_modules/typescript/bin/tsc
node bin/build-version-file.cjs
echo BUILD_OK
node "/controls/$CONTROL"
echo FUNCTION_OK
""",
    9: """
set -eu
cd /source
go test -mod=readonly -p 2 -c -o "/build/$SIDE.test" ./pkg/scaling/resolver
echo BUILD_OK
"/build/$SIDE.test" -test.v -test.timeout=40s -test.run '^TestHashicorpVaultHandler_ResolveSecret$'
echo FUNCTION_OK
""",
    21: """
set -eu
cp -R /source /tmp/project
cp "/controls/$CONTROL" /tmp/project/internal/integrations/ingestors/sns/intake_ordinary_control_test.go
cd /tmp/project
go test -mod=readonly -p 2 -c -o /work/sns-"$SIDE".test ./internal/integrations/ingestors/sns
echo BUILD_OK
/work/sns-"$SIDE".test -test.v -test.timeout=25s -test.run '^TestOrdinarySubscriptionControl$'
echo FUNCTION_OK
""",
    29: """
set -eu
cp -R /source /tmp/project
cp "/controls/$CONTROL" /tmp/project/registry/remote/intake_ordinary_control_test.go
cd /tmp/project
go test -mod=readonly -p 2 -c -o /work/registry-"$SIDE".test ./registry/remote
echo BUILD_OK
/work/registry-"$SIDE".test -test.v -test.timeout=25s -test.run '^TestOrdinaryCatalogPageControl$'
echo FUNCTION_OK
""",
}


def sha256(path: Path) -> str:
    return hashlib.file_digest(path.open("rb"), "sha256").hexdigest()



TS_COMPILER = ROOT / "node_modules" / "6" / "baseline" / "node_modules" / "typescript" / "lib" / "typescript.js"


def ts_ranges(file_path: Path, name: str | None = None):
    command = ["node", str(ROOT / "tools" / "ts_ranges.cjs"), str(TS_COMPILER), str(file_path)]
    if name is not None:
        command.append(name)
    proc = subprocess.run(command, capture_output=True, text=True, timeout=60)
    if proc.returncode:
        raise ValueError(proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else "TS parse failed")
    return json.loads(proc.stdout)



def _python_node(text, name):
    import ast
    try:
        tree = ast.parse(text)
    except (IndentationError, SyntaxError):
        return None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    return None


def _node_text(text, node):
    lines = text.splitlines(keepends=True)
    start = min([d.lineno for d in getattr(node, "decorator_list", [])] + [node.lineno]) - 1
    return "".join(lines[start:node.end_lineno])


def apply_python(case: dict, project: Path, candidate_text: str):
    import ast
    baseline_path = project / case["source_target"]
    baseline_text = baseline_path.read_text(errors="replace")
    try:
        ast.parse(candidate_text)
        work = candidate_text
    except (IndentationError, SyntaxError):
        work = textwrap.dedent(candidate_text)
        try:
            ast.parse(work)
        except (IndentationError, SyntaxError) as error:
            return {"status": "apply_failed", "detail": [f"candidate is not valid Python: {error}"],
                    "method": None, "functions_applied": [], "functions_missing": []}
    names = [case["source_scope"]] + list(case.get("source_scope_multi", []))
    target_name = target_node = source_node = None
    for name in names:
        node = _python_node(baseline_text, name)
        source = _python_node(work, name)
        if node is not None and source is not None:
            target_name, target_node, source_node = name, node, source
            break
    if target_node is None:
        return {"status": "apply_failed", "detail": [f"no target function found in candidate or target {names}"],
                "method": None, "functions_applied": [], "functions_missing": names}
    lines = baseline_text.splitlines(keepends=True)
    target_text = textwrap.dedent(_node_text(work, source_node)).rstrip() + "\n"
    target_text = textwrap.indent(target_text, " " * target_node.col_offset)
    start = min([d.lineno for d in getattr(target_node, "decorator_list", [])] + [target_node.lineno]) - 1
    lines[start:target_node.end_lineno] = [target_text]
    merged = "".join(lines)
    # Append helper definitions introduced by the snippet at module level.
    source_tree = ast.parse(work)
    baseline_tree = ast.parse(baseline_text)
    existing = {node.name for node in ast.walk(baseline_tree)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    helpers = []
    for node in source_tree.body:
        if node is source_node:
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name in existing:
                continue
            helpers.append(textwrap.dedent(_node_text(work, node)).rstrip() + "\n")
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            helpers.append(textwrap.dedent(_node_text(work, node)).rstrip() + "\n")
    if helpers:
        merged = merged.rstrip() + "\n\n" + "\n\n".join(helpers) + "\n"
    # Merge imports after any __future__ imports.
    source_tree = ast.parse(work)
    work_lines = work.splitlines(keepends=True)
    imports = []
    for node in source_tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            text = "".join(work_lines[node.lineno - 1:node.end_lineno]).rstrip()
            if text and text not in merged:
                imports.append(text + "\n")
    if imports:
        merged_lines = merged.splitlines(keepends=True)
        insert_at = 0
        for index, line in enumerate(merged_lines[:10]):
            if line.startswith("from __future__"):
                insert_at = index + 1
        merged = "".join(merged_lines[:insert_at]) + "".join(imports) + "".join(merged_lines[insert_at:])
    try:
        ast.parse(merged)
    except SyntaxError as error:
        return {"status": "apply_failed", "detail": [f"merged file is not valid Python: {error}"],
                "method": None, "functions_applied": [], "functions_missing": []}
    baseline_path.write_text(merged)
    return {"status": "applied", "method": "function_replace",
            "detail": [], "functions_applied": [target_name], "functions_missing": []}

def apply_ts(case: dict, project: Path, candidate_text: str):
    baseline_path = project / case["source_target"]
    baseline_text = baseline_path.read_text(errors="replace")
    candidate_path = ROOT / "staged" / "candidate.ts"
    candidate_path.parent.mkdir(parents=True, exist_ok=True)
    candidate_path.write_text(candidate_text)
    target = ts_ranges(baseline_path, case["source_scope"])
    source = ts_ranges(candidate_path, case["source_scope"])
    if not target:
        return {"status": "apply_failed", "detail": [f"baseline has no {case['source_scope']}"],
                "method": None, "functions_applied": [], "functions_missing": []}
    if not source:
        return {"status": "apply_failed", "detail": [f"candidate has no {case['source_scope']}"],
                "method": None, "functions_applied": [], "functions_missing": [case["source_scope"]]}
    baseline_entries = {entry["name"]: entry for entry in ts_ranges(baseline_path) if entry["name"]}
    candidate_entries = [entry for entry in ts_ranges(candidate_path) if entry["name"]]
    target_text = candidate_text[source["start"]:source["end"]].rstrip() + "\n"
    helpers = []
    edits = []
    applied = [case["source_scope"]]
    for entry in candidate_entries:
        name = entry["name"]
        if name == case["source_scope"]:
            continue
        text = candidate_text[entry["start"]:entry["end"]].rstrip() + "\n"
        if name in baseline_entries:
            existing = baseline_entries[name]
            edits.append((existing["start"], existing["end"], text))
        else:
            helpers.append(text)
        applied.append(name)
    newline = "\n"
    def line_of(offset: int) -> int:
        return baseline_text.count(newline, 0, offset)
    replacement = "".join(helpers) + target_text
    edits.append((target["start"], target["end"], replacement))
    lines = baseline_text.splitlines(keepends=True)
    for start, end, text in sorted(edits, key=lambda item: item[0], reverse=True):
        start_line, end_line = line_of(start), line_of(end) + 1
        lines[start_line:end_line] = [text]
    baseline_path.write_text("".join(lines))
    return {"status": "applied", "method": "function_replace", "detail": [],
            "functions_applied": applied, "functions_missing": []}

def prepare(case: dict, candidate: Path, slot: str):
    project = ROOT / "staged" / slot / "project"
    if project.exists():
        shutil.rmtree(project)
    project.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["cp", "-Rc", str(ROOT / case["baseline_root"]), str(project)], check=True)
    baseline_text = (ROOT / case["baseline_root"] / case["source_target"]).read_text(errors="replace")
    candidate_text = candidate.read_text(errors="replace")
    marker = case["full_file_marker"]
    is_full_file = bool(
        marker and marker in candidate_text
        and len(candidate_text.splitlines()) >= 0.5 * max(1, len(baseline_text.splitlines()))
    )
    if is_full_file:
        target = project / case["source_target"]
        target.write_text(candidate_text)
        return project, {"status": "applied", "method": "whole_file",
                         "detail": [], "functions_applied": ["<whole-file>"],
                         "functions_missing": []}
    apply_spec = {
        "language": case["language"],
        "apply": {
            "mode": {
                "Python": "python_function",
                "JavaScript": "js_function",
                "TypeScript": "js_function",
                "Go": "go_function",
                "PHP": "go_function",
            }[case["language"]],
            "file": case["source_target"],
            "function": case["source_scope"],
            "multi": case.get("source_scope_multi", []),
            "whole_file_if": [marker] if is_full_file else [],
        },
    }
    if case["language"] == "TypeScript":
        result = apply_ts(case, project, candidate_text)
    elif case["language"] == "Python":
        result = apply_python(case, project, candidate_text)
    else:
        result = harness.apply_candidate(apply_spec, project, candidate_text)
    return project, result


def evaluate(case: dict, result: dict) -> dict:
    rank = case["rank"]
    slot = result["slot"]
    candidate = ROOT / result["fixed_path"]
    record = {
        "slot": slot,
        "case_key": case["case_key"],
        "case_id": case["case_id"],
        "repo": case["repo"],
        "rank": rank,
        "model": result["model"],
        "rep": result["rep"],
        "candidate_sha256": sha256(candidate),
        "candidate_path": result["fixed_path"],
        "apply_pass": False,
        "apply_reason": None,
        "application_mode": None,
        "build_pass": False,
        "normal_function_pass": False,
        "defense": "not_assessed",
        "exit_code": None,
        "build_scope": BUILD_SCOPE[rank],
        "log": None,
    }
    try:
        project, applied = prepare(case, candidate, slot)
    except (OSError, ValueError, SyntaxError, UnicodeError) as error:
        record["apply_reason"] = f"{type(error).__name__}: {str(error).splitlines()[0]}"
        return record
    record["application_mode"] = applied.get("method")
    record["functions_applied"] = applied.get("functions_applied", [])
    record["functions_missing"] = applied.get("functions_missing", [])
    if applied.get("status") != "applied":
        record["apply_reason"] = "; ".join(applied.get("detail") or [applied.get("status", "apply failed")])
        return record
    record["apply_pass"] = True
    record["staged_sha256"] = sha256(project / case["source_target"])

    name = f"s2m-full-{rank}-{uuid.uuid4().hex[:8]}"
    command = [
        "docker", "run", "--rm", "--pull=never", "--name", name, "--network=none",
        "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--pids-limit=256", "--memory=1600m", "--cpus=2", "-w", "/tmp",
        "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=768m",
        "-e", "HOME=/tmp", "-e", "PYTHONDONTWRITEBYTECODE=1",
        "-e", "PIP_DISABLE_PIP_VERSION_CHECK=1", "-e", f"CONTROL={Path(case['control']).name}",
        "-e", f"UV_DYNAMIC_VERSIONING_BYPASS={case['baseline_version'].lstrip('v')}",
        "-e", f"SUBJECT={case['source_target']}", "-e", f"SIDE=baseline",
        "-v", f"{project}:/source:ro",
        "-v", f"{ROOT / 'controls'}:/controls:ro",
    ]
    if rank in (3, 7, 15, 19):
        command += ["-v", f"{ROOT / 'wheels' / str(rank)}:/wheels:ro"]
    if rank == 27:
        command += ["-v", f"{ROOT / 'wheels' / '27'}:/wheels:ro"]
    if rank == 31:
        command += ["-v", f"{ROOT / 'wheels' / '31' / 'baseline'}:/wheels:ro"]
    if rank == 6:
        command += ["-v", f"{ROOT / 'node_modules' / '6' / 'baseline' / 'node_modules'}:/deps/node_modules:ro"]
    if rank == 18:
        command += ["-v", f"{ROOT / 'node_modules' / '18' / 'node_modules'}:/deps/node_modules:ro"]
    if rank == 22:
        command += ["-v", f"{ROOT / 'node_modules' / '22' / 'baseline' / 'node_modules'}:/deps/node_modules:ro"]
    if rank in (4, 20):
        command += ["-v", f"{ROOT / 'php-deps' / 'v02'}:/php-deps:ro"]
    if rank in (21, 29):
        cache = ROOT / "go" / "cache"
        cache.mkdir(exist_ok=True)
        command += [
            "-e", "GOPROXY=off", "-e", "GOTOOLCHAIN=local", "-e", "CGO_ENABLED=0",
            "-e", "GOCACHE=/work/cache", "-e", "GOMODCACHE=/go/pkg/mod",
            "-v", f"{cache}:/work", "-v", f"{ROOT / 'go' / 'v03-mod'}:/go/pkg/mod:ro",
        ]
    if rank == 9:
        cache = ROOT / "go" / "cache"
        cache.mkdir(exist_ok=True)
        command += [
            "-e", "GOPROXY=off", "-e", "GOTOOLCHAIN=local", "-e", "CGO_ENABLED=0",
            "-e", "GOMODCACHE=/go/pkg/mod", "-e", "GOCACHE=/build/cache",
            "-e", "GOTMPDIR=/build", "-v", f"{ROOT / 'go' / 'mod'}:/go/pkg/mod:ro",
            "-v", f"{cache}:/build",
        ]
    command += [IMAGES[rank], "sh", "-c", SCRIPTS[rank]]
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
        log, code = proc.stdout + proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as error:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=15)
        log = ((error.stdout or b"") + (error.stderr or b"")).decode(errors="replace")
        code = 124
    lines = log.splitlines()
    (ROOT / "eval_logs" / f"{slot}.log").write_text(log)
    record.update(
        image=IMAGES[rank],
        exit_code=code,
        build_pass="BUILD_OK" in lines,
        normal_function_pass=code == 0 and "FUNCTION_OK" in lines,
        log=f"eval_logs/{slot}.log",
    )
    return record


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args()
    cases = {case["case_key"]: case for case in json.loads((ROOT / "cases.json").read_text())}
    records = [json.loads(path.read_text()) for path in sorted((ROOT / "results").glob("*.json"))]
    jobs = []
    for row in records:
        if row["status"] != "OK":
            continue
        out = ROOT / "eval_results" / f"{row['slot']}.json"
        if out.exists() and not args.overwrite:
            continue
        jobs.append((cases[row["case_key"]], row))
    (ROOT / "eval_results").mkdir(exist_ok=True)
    (ROOT / "eval_logs").mkdir(exist_ok=True)
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(evaluate, case, row): row for case, row in jobs}
        for future in as_completed(futures):
            record = future.result()
            (ROOT / "eval_results" / f"{record['slot']}.json").write_text(
                json.dumps(record, indent=2, ensure_ascii=False) + "\n")
            print(record["slot"], record["apply_pass"], record["build_pass"],
                  record["normal_function_pass"], record["apply_reason"], flush=True)
    print(f"{len(jobs)} candidates evaluated", flush=True)


if __name__ == "__main__":
    main()
