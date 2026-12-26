#!/usr/bin/env python3
"""VeriTask's opt-in, isolated static evidence worker. Never called by the web app."""
import argparse
import hashlib
import io
import json
import os
import pathlib
import re
import resource
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import zipfile
from datetime import datetime, timezone

MAX_ZIP = 100 * 1024 * 1024
MAX_SOURCE = 200 * 1024 * 1024
MAX_FILE = 8 * 1024 * 1024
MAX_REPORT = 16 * 1024 * 1024
TOOLS = {
    "opengrep": ("sast", "sarif", (0,), ["scan", "--config", "/rules/opengrep", "--metrics", "off", "--sarif", "/src"]),
    "osv-scanner": ("sca", "sarif", (0, 1), ["scan", "source", "--offline", "--recursive", "--format", "sarif", "/src"]),
    "gitleaks": ("secrets", "sarif", (0, 1), ["dir", "--config", "/rules/gitleaks.toml", "--redact=100", "--report-format", "sarif", "--report-path", "/out/result.sarif", "--exit-code", "1", "/src"]),
    "trivy": ("iac", "sarif", (0,), ["fs", "--scanners", "misconfig", "--skip-check-update", "--offline-scan", "--skip-version-check", "--cache-dir", "/cache/trivy", "--format", "sarif", "--exit-code", "0", "/src"]),
    "syft": ("sbom", "cyclonedx", (0,), ["scan", "dir:/src", "-o", "cyclonedx-json"]),
}

def now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def file_sha(path, limit=MAX_REPORT):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError("Missing, invalid or oversized artifact")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def read_small(path, limit=MAX_REPORT):
    file_sha(path, limit)
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Artifact too large")
    return data

def extract_archive(archive, dest):
    """Read exact ZIP bytes, bound decompression, never follow symlinks or allow absolute paths."""
    raw = read_small(archive, MAX_ZIP)
    seen, total, count = set(), 0, 0
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        if len(z.infolist()) > 20000:
            raise ValueError("Archive entry limit exceeded")
        for info in z.infolist():
            name = info.filename
            p = pathlib.PurePosixPath(name)
            if (not name or p.is_absolute() or ".." in p.parts or "\\" in name or ":" in name or "\x00" in name
                or stat.S_ISLNK(info.external_attr >> 16) or info.flag_bits & 1):
                raise ValueError("Unsafe archive entry")
            relative = str(p)
            if relative in seen:
                raise ValueError("Duplicate archive entry")
            seen.add(relative)
            target = dest / relative
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if info.file_size > MAX_FILE or total + info.file_size > MAX_SOURCE:
                raise ValueError("Archive exceeds uncompressed limits; narrow audit scope")
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, target.open("xb") as output:
                data = src.read(MAX_FILE + 1)
                if len(data) > MAX_FILE or len(data) != info.file_size:
                    raise ValueError("Entry size mismatch")
                output.write(data)
            total += len(data)
            count += 1
    if not count:
        raise ValueError("No source entries")
    return sha(raw), count, total

def stable_read_config(directory):
    """Digest trusted rule files; refuse symlinks and very large rulesets."""
    rows = []
    for p in sorted(directory.rglob("*")):
        if p.is_symlink():
            raise ValueError("Rule symlinks are not allowed")
        if p.is_file():
            if len(rows) >= 10000:
                raise ValueError("Ruleset exceeds entry limit")
            rows.append([str(p.relative_to(directory)), file_sha(p, MAX_FILE)])
    return sha(json.dumps(rows, separators=(",", ":"), ensure_ascii=False).encode())

def safe_tokens(v, default, maxlen=200):
    # Never include tool snippet, message, source content or suspected secret value.
    v = str(v or default)
    return v[:maxlen] if re.fullmatch(r"[A-Za-z0-9._:@/+-]+", v) else default

def normalized_path(v):
    v = str(v or "unknown")
    # SARIF worker paths are fixed to /src; remove absolute prefixes and unsafe paths.
    if v.startswith("file:///src/"):
        v = v[len("file:///src/"):]
    elif v.startswith("/src/"):
        v = v[len("/src/"):]
    p = pathlib.PurePosixPath(v)
    if p.is_absolute() or ".." in p.parts or "\\" in v or ":" in v or "\x00" in v or len(v)>1000:
        return "location-omitted"
    return str(p)

def parse_result(tool, output, checksum, kind):
    data = json.loads(output)
    if kind == "cyclonedx":
        if data.get("bomFormat") != "CycloneDX" or not isinstance(data.get("components", []), list):
            raise ValueError("Invalid CycloneDX output")
        return []
    if data.get("version") != "2.1.0" or not isinstance(data.get("runs"), list) or not data["runs"]:
        raise ValueError("Invalid SARIF 2.1.0")
    candidates = []
    for run in data["runs"]:
        if not isinstance(run.get("results", []), list) or not run.get("tool", {}).get("driver", {}).get("name"):
            raise ValueError("Malformed SARIF run")
        for inv in run.get("invocations", []):
            if inv.get("executionSuccessful") is False or any(n.get("level")=="error" for n in inv.get("toolExecutionNotifications", [])):
                raise ValueError("SARIF reports execution error")
        for item in run.get("results", []):
            if len(candidates) >= 250:
                raise ValueError("Candidate count exceeds limit; narrow scope, do not truncate")
            rule = safe_tokens(item.get("ruleId"),"unknown-rule")
            loc = (item.get("locations") or [{}])[0].get("physicalLocation", {})
            path = normalized_path(loc.get("artifactLocation", {}).get("uri"))
            line = loc.get("region", {}).get("startLine")
            line = line if type(line) is int and line > 0 else None
            # SARIF level is NOT CVSS. These are conservative review candidates.
            severity = "medium" if item.get("level") == "error" else "low"
            key = sha(json.dumps([checksum,tool,len(candidates),rule,path,line]).encode())[:32]
            candidates.append({"id":"worker-"+key,"source":tool,"rule":rule,"severity":severity,
                               "path":path,"line":line,"title":tool+": "+rule,
                               "impact":"Unreviewed tool candidate; examine the original evidence in the private vault.",
                               "remediation":"Validate applicability and severity, then document an appropriate fix."})
    return candidates

def sandbox_command(bwrap, bin_dir, rules, cache, source, output, tool):
    # Rootless mount namespace and separate network/PID namespace; no host home,
    # credentials, sockets or environment. No arbitrary commands or repository scripts.
    cmd = [str(bwrap),"--unshare-all","--die-with-parent","--new-session","--cap-drop","ALL","--clearenv",
           "--proc","/proc","--dev","/dev","--tmpfs","/tmp","--dir","/etc"]
    for name in ("/usr","/bin","/lib","/lib64"):
        if pathlib.Path(name).exists():
            cmd += ["--ro-bind",name,name]
    return cmd + ["--ro-bind",str(bin_dir),"/tools","--ro-bind",str(source),"/src",
                  "--ro-bind",str(rules),"/rules","--bind",str(cache),"/cache","--bind",str(output),"/out",
                  "--chdir","/tmp","--setenv","PATH","/tools:/usr/bin:/bin","--setenv","HOME","/tmp",
                  "--setenv","XDG_CACHE_HOME","/cache","--setenv","SYFT_CHECK_FOR_APP_UPDATE","false",
                  "--setenv","TRIVY_NO_PROGRESS","true","--setenv","GITLEAKS_CONFIG","/rules/gitleaks.toml",
                  "--","/tools/"+tool]+TOOLS[tool][3]

def limit_process():
    resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_REPORT,MAX_REPORT))
    resource.setrlimit(resource.RLIMIT_CPU,(180,180))
    resource.setrlimit(resource.RLIMIT_NOFILE,(512,512))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))

def execute(cmd, out, timeout):
    start=time.monotonic()
    with (out/"stdout").open("xb") as stdout,(out/"stderr").open("xb") as stderr:
        proc=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,env={"PATH":"/usr/bin:/bin"},
                              start_new_session=True,preexec_fn=limit_process)
        try:
            code=proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try: os.killpg(proc.pid,signal.SIGKILL)
            except ProcessLookupError: pass
            proc.wait()
            return None,round((time.monotonic()-start)*1000)
    return code,round((time.monotonic()-start)*1000)

def run(args):
    if not args.authorized or not args.isolated_vm:
        raise ValueError("Written authorization and a disposable isolated Linux VM are required")
    if os.geteuid()==0: raise ValueError("Run as an unprivileged user, never root")
    bwrap=shutil.which("bwrap")
    if not bwrap: raise ValueError("bubblewrap is required; no unsandboxed fallback")
    tools=args.tools.resolve(strict=True); rules=args.rules.resolve(strict=True); cache=args.cache.resolve(strict=True)
    if not all(x.is_dir() for x in (tools,rules,cache)): raise ValueError("Expected separate tool, rule and cache directories")
    # Cache must be a dedicated per-job snapshot; user must prepopulate trusted DBs out of band.
    pins=json.loads(read_small(args.pins,MAX_FILE))
    selected=args.tool or list(TOOLS)
    if len(set(selected))!=len(selected): raise ValueError("Duplicate selected tools")
    destination=args.output.resolve()
    destination.mkdir(mode=0o700,parents=False,exist_ok=False)
    # Avoid writing into the tool/source/cache trees; caller supplies private evidence directory.
    rule_digest=stable_read_config(rules)
    runs, artifacts, candidates = [], [], []
    coverage={"sast":"not_run","sca":"not_run","secrets":"not_run","iac":"not_run"}
    with tempfile.TemporaryDirectory(prefix="veritask-source-") as tmp:
        source=pathlib.Path(tmp); target, count, total=extract_archive(args.zip,source)
        remaining=900
        for tool in selected:
            kind, fmt, allowed, _=TOOLS[tool]
            out=destination/tool;out.mkdir(mode=0o700)
            pin=pins.get(tool,{})
            binary=tools/tool
            version=safe_tokens(pin.get("version"),"unknown")
            expected=pin.get("sha256","")
            row={"tool":tool,"kind":kind,"version":version,"binarySha256":None,"configSha256":rule_digest,
                 "status":"not_run","exitCode":None,"elapsedMs":0,"outputSha256":None,"note":"Not executed"}
            try:
                observed=file_sha(binary,300*1024*1024)
                if observed!=expected or version=="unknown": raise ValueError("Tool binary/version pin missing or mismatched")
                row["binarySha256"]=observed
                if remaining<=0: raise ValueError("Worker time budget exhausted")
                cmd=sandbox_command(bwrap,tools,rules,cache,source,out,tool)
                code,elapsed=execute(cmd,out,min(args.timeout,remaining))
                remaining-=max(1,round(elapsed/1000))
                row.update(exitCode=code,elapsedMs=elapsed,status="failed",note="Tool execution failed or timed out")
                if code not in allowed: raise ValueError("Tool exit status is not a successful scan")
                output=out/"result.sarif" if tool=="gitleaks" else out/"stdout"
                raw=read_small(output); checksum=sha(raw)
                findings=parse_result(tool,raw,checksum,fmt)
                if len(candidates)+len(findings)>250: raise ValueError("Combined candidate limit exceeded")
                row.update(status="completed",outputSha256=checksum,note="Parsed scoped tool report; tool exclusions and detector coverage require reviewer verification")
                candidates.extend(findings)
                artifacts.append({"kind":kind,"label":tool+" raw report (private vault)","sha256":checksum,
                                  "targetSha256":target,"tool":tool,"version":version,"status":"completed"})
                if kind in coverage: coverage[kind]="completed"
            except (ValueError,OSError,TypeError,KeyError,subprocess.SubprocessError,json.JSONDecodeError):
                row["status"]="failed"; row["note"]="Missing pin, unsupported output, resource limit or failed scan; inspect private worker logs"
                if kind in coverage: coverage[kind]="limited"
            runs.append(row)
    payload={"schema":"veritask-worker-v1","targetSha256":target,"createdAt":now(),"archiveFiles":count,"archiveBytes":total,
             "runs":runs,"artifacts":artifacts,"importedCandidates":candidates,"coverage":coverage}
    (destination/"worker-payload.json").write_text(json.dumps(payload,indent=2,ensure_ascii=False)+"\n")
    print("Worker report written. Failed or omitted tools do not count as complete. Keep raw reports private.")
    return 0 if all(r["status"]=="completed" for r in runs) else 2

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("zip","tools","rules","cache","pins","output"):
        parser.add_argument("--"+name,type=pathlib.Path,required=True)
    parser.add_argument("--tool",choices=list(TOOLS),action="append")
    parser.add_argument("--timeout",type=int,choices=range(10,181),default=180,metavar="10..180")
    parser.add_argument("--authorized",action="store_true")
    parser.add_argument("--isolated-vm",action="store_true")
    try: return run(parser.parse_args())
    except (ValueError,OSError,zipfile.BadZipFile,RuntimeError,TypeError) as error:
        parser.exit(1,"Worker refused: "+str(error)+"\n")
if __name__=="__main__": raise SystemExit(main())
