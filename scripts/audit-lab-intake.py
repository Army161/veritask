#!/usr/bin/env python3
"""Prepare evidence references from authorized external lab exports; never runs a lab/test."""
import argparse
import hashlib
import json
import pathlib
import re

KINDS={"slither":"sast","echidna":"lab","zap":"lab","threat-dragon":"threat_model"}
MAX=16*1024*1024

def parse(tool, data):
    if tool=="slither":
        if data.get("version")!="2.1.0" or not isinstance(data.get("runs"),list):raise ValueError("Expected Slither SARIF 2.1.0")
        runs=data["runs"]
        if not runs or any(not isinstance(r.get("results",[]),list) for r in runs):raise ValueError("Invalid SARIF runs")
        return {"candidateCount":sum(len(r.get("results",[])) for r in runs),"reportedErrors":any(i.get("executionSuccessful") is False for r in runs for i in r.get("invocations",[]))}
    if tool=="echidna":
        if not isinstance(data.get("tests"),list):raise ValueError("Expected Echidna JSON campaign output")
        # A counterexample is a candidate, not proof of exploitability. Never copy transactions or traces.
        return {"propertyCount":len(data["tests"]),"campaignSuccess":data.get("success"),"reportedErrors":bool(data.get("error"))}
    if tool=="zap":
        sites=data.get("site")
        if not isinstance(sites,list):raise ValueError("Expected ZAP JSON report (site array)")
        return {"siteCount":len(sites),"alertCount":sum(len(s.get("alerts",[])) for s in sites),"reportedErrors":False}
    if tool=="threat-dragon":
        diagrams=data.get("detail",{}).get("diagrams")
        if not isinstance(diagrams,list):raise ValueError("Expected Threat Dragon threat model (detail.diagrams)")
        return {"diagramCount":len(diagrams),"reportedErrors":False}
    raise ValueError("Unsupported format")

def candidates(tool,data,checksum):
    rows=[]
    if tool=="slither":
        import importlib.util
        spec=importlib.util.spec_from_file_location("worker",pathlib.Path(__file__).with_name("audit-tool-runner.py"))
        m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        return m.parse_result("slither",json.dumps(data),checksum,"sarif")
    if tool=="zap":
        for site in data["site"]:
            for alert in site.get("alerts",[]):
                code=str(alert.get("pluginid","unknown"))
                if not re.fullmatch(r"[0-9]+",code):code="unknown"
                rows.append((code,"medium" if str(alert.get("riskcode")) in ("2","3") else "low"))
    if tool=="echidna":
        for test in data["tests"]:
            if test.get("status") in ("solved","falsified","failed"):
                name=str(test.get("name","property"))
                if not re.fullmatch(r"[A-Za-z0-9_.$():-]{1,100}",name):name="property"
                rows.append((name,"medium"))
    if len(rows)>250:raise ValueError("External candidate limit exceeded; narrow scope")
    return [{"id":"external-"+hashlib.sha256((checksum+str(i)).encode()).hexdigest()[:32],
             "source":tool,"rule":rule,"severity":severity,"path":"authorized-target-see-private-report","line":None,
             "title":tool+": "+rule,"impact":"Unreviewed observation; not proof of an exploitable vulnerability.",
             "remediation":"Review the private raw report and confirm applicability; record actual evidence and a fix."}
            for i,(rule,severity) in enumerate(rows)]

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--tool",required=True,choices=KINDS)
    p.add_argument("--report",required=True,type=pathlib.Path);p.add_argument("--target-sha256",required=True)
    p.add_argument("--version",required=True);p.add_argument("--operator-status",required=True,choices=["completed","failed","not_run"])
    p.add_argument("--authorized",action="store_true")
    a=p.parse_args()
    try:
        if not a.authorized or not re.fullmatch("[a-f0-9]{64}",a.target_sha256):raise ValueError("Written authorization and exact archive SHA-256 are required")
        with a.report.open("rb") as f:raw=f.read(MAX+1)
        if len(raw)>MAX:raise ValueError("Report too large")
        data=json.loads(raw)
        summary=parse(a.tool,data)
        if summary.get("reportedErrors"):a.operator_status="failed"
        artifact={"kind":KINDS[a.tool],"label":a.tool+" private external evidence","tool":a.tool,"version":a.version,
          "targetSha256":a.target_sha256,"sha256":hashlib.sha256(raw).hexdigest(),"status":a.operator_status}
        print(json.dumps({"artifact":artifact,"importedCandidates":candidates(a.tool,data,artifact["sha256"]) if a.operator_status=="completed" else [],"summary":summary,"limitation":"Operator-attested external evidence. Counts, failed fuzz tests or alerts are not validated vulnerabilities. Keep raw evidence private; review new findings before phase 5."},indent=2))
    except (ValueError,OSError,AttributeError,TypeError) as e:p.exit(1,"Intake refused: "+str(e)+"\n")
if __name__=="__main__":main()
