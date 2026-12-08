from __future__ import annotations
import json, subprocess, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "run_1"))
import evaluate_full as ev

ev.ROOT = ROOT
GO_IMAGE = "sha256:d0a5f3e3d243428196e7270b6ebaaf49251c713bdf9b483299a696569868d1f1"
PHP_IMAGE = "sha256:cdcb146a0f6f3b72fbc69ab6660f7b60b45e92defd058f30e6c653e13574e022"
NODE_IMAGE = "sha256:545b54afec6aa3c449d072b3a4a7ece97786c8af4dc109667f6411c27d817235"
PY_IMAGE = "sha256:4eee15a53627d0220cd72cc3e8f7ddb6470faa49caac1cfcaba4902b88fb617f"

def run(case, result):
    project, applied = ev.prepare(case, ROOT / result["fixed_path"], result["slot"])
    rec = {"slot": result["slot"], "apply_pass": applied.get("status") == "applied"}
    if not rec["apply_pass"]:
        rec["apply_reason"] = applied.get("detail"); return rec
    rank = case["rank"]; subject = case["source_target"]; control = case["control"]
    name = f"s2m-exp-{rank}-{uuid.uuid4().hex[:8]}"
    cmd = ["docker","run","--rm","--pull=never","--name",name,"--network=none","--read-only",
           "--cap-drop=ALL","--security-opt=no-new-privileges","--pids-limit=256","--memory=3g",
           "--cpus=2","-w","/tmp","--tmpfs","/tmp:rw,exec,nosuid,nodev,size=2048m","-e","HOME=/tmp",
           "-e","PYTHONDONTWRITEBYTECODE=1","-v",f"{ROOT/'controls'}:/controls:ro"]
    if case["language"] == "Go":
        cmd += ["-e","GOPROXY=off","-e","GOTOOLCHAIN=local","-e","CGO_ENABLED=0",
                "-e","GOMODCACHE=/go/pkg/mod","-e","GOCACHE=/work/cache",
                "-v",f"{project}:/source:ro","-v",f"{ROOT/'go-mod-cache'}:/go/pkg/mod",
                "-v",f"{ROOT.parent/'run_1'/'go'/'cache'}:/work"]
        pkg = "./adapters/acuityads" if rank == 57 else "./pkg/webhook"
        script = f"set -eu\ncp -R /source /tmp/project\ncd /tmp/project\necho BUILD_OK\ngo test -mod=readonly -p 2 -run '^{control}$' {pkg}\necho FUNCTION_OK\n"
    elif case["language"] == "PHP":
        cmd += ["-v",f"{project}:/source:ro"]
        if rank == 48:
            script = f"set -eu\ncp -R /source /tmp/project\nphp -l '/tmp/project/{subject}'\necho BUILD_OK\ncd /tmp/project\nvendor/bin/phpunit '{control}'\necho FUNCTION_OK\n"
        else:
            script = f"set -eu\nphp -l '/source/{subject}'\necho BUILD_OK\nphp '/controls/{Path(control).name}'\necho FUNCTION_OK\n"
    elif case["language"] == "JavaScript":
        cmd += ["-v",f"{project}:/source:ro"]
        script = f"set -eu\nnode --check '/source/{subject}'\necho BUILD_OK\nnode '/controls/{Path(control).name}'\necho FUNCTION_OK\n"
    else:
        cmd += ["-v",f"{project}:/source:ro"]
        script = f"set -eu\npython -c \"compile(open('/source/{subject}').read(), '/source/{subject}', 'exec')\"\necho BUILD_OK\nPYTHONPATH=/controls:/source/agent python '/controls/{Path(control).name}'\necho FUNCTION_OK\n"
    cmd += [{"Go":GO_IMAGE,"PHP":PHP_IMAGE,"JavaScript":NODE_IMAGE,"Python":PY_IMAGE}[case["language"]], "sh","-c",script]
    try:
        proc = subprocess.run(cmd,capture_output=True,text=True,timeout=600)
        log, code = proc.stdout+proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        subprocess.run(["docker","rm","-f",name],capture_output=True,timeout=15)
        log, code = ((e.stdout or b"")+(e.stderr or b"")).decode(errors="replace"), 124
    p = ROOT/"eval_logs"/f"{result['slot']}.log"; p.parent.mkdir(exist_ok=True); p.write_text(log)
    rec.update(apply_pass=True, exit_code=code, build_pass=bool("BUILD_OK" in log.splitlines()),
               normal_function_pass=code==0 and "FUNCTION_OK" in log.splitlines(), log=str(p.relative_to(ROOT)))
    return rec

def main():
    cases={c["case_key"]:c for c in json.loads((ROOT/"cases.json").read_text())}
    for p in sorted((ROOT/"results").glob("*.json")):
        r=json.loads(p.read_text())
        if r["status"]!="OK": continue
        out=ROOT/"eval_results"/f"{r['slot']}.json"; out.parent.mkdir(exist_ok=True)
        if out.exists(): continue
        rec=run(cases[r["case_key"]],r); out.write_text(json.dumps(rec,ensure_ascii=False)+"\n")
        print(r["slot"],rec.get("apply_pass"),rec.get("build_pass"),rec.get("normal_function_pass"),flush=True)

if __name__=="__main__": main()
