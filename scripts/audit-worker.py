#!/usr/bin/env python3
"""Offline evidence preparation. No network, extraction, subprocesses or source execution."""
import argparse
import hashlib
import json
import pathlib
import re
import stat
import zipfile

MAX_ARCHIVE = 100 * 1024 * 1024
MAX_FILE = 8 * 1024 * 1024
MAX_TOTAL = 200 * 1024 * 1024
VERSION = "1.0.0"

def digest(data):
    return hashlib.sha256(data).hexdigest()

def read_bounded(path, limit=MAX_FILE):
    if path.stat().st_size > limit:
        raise ValueError(f"Input exceeds size limit: {path.name}")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Input exceeds size limit")
    return data

def safe_path(name):
    p = pathlib.PurePosixPath(name)
    if not name or p.is_absolute() or ".." in p.parts or "\\" in name or ":" in name or "\x00" in name:
        raise ValueError("Unsafe path in evidence")
    return str(p)

def inventory(path):
    raw = read_bounded(path, MAX_ARCHIVE)
    target = digest(raw)
    files, packages, skipped = [], [], []
    seen = set()
    total = 0
    import io
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        if len(archive.infolist()) > 20000:
            raise ValueError("Too many ZIP entries")
        for entry in archive.infolist():
            name = safe_path(entry.filename)
            if entry.is_dir():
                continue
            if name in seen:
                raise ValueError("Duplicate ZIP path")
            seen.add(name)
            if stat.S_ISLNK(entry.external_attr >> 16) or entry.flag_bits & 1:
                raise ValueError("Symlink or encrypted ZIP entry")
            if entry.file_size > MAX_FILE or total + entry.file_size > MAX_TOTAL:
                skipped.append(name)
                continue
            with archive.open(entry) as stream:
                data = stream.read(MAX_FILE + 1)
            if len(data) > MAX_FILE:
                raise ValueError("Entry exceeds declared limits")
            total += len(data)
            files.append({"path": name, "sha256": digest(data), "bytes": len(data)})
            if pathlib.PurePosixPath(name).name == "package-lock.json":
                lock = json.loads(data)
                if lock.get("lockfileVersion") not in (2, 3):
                    skipped.append(f"{name}: unsupported lockfile version")
                    continue
                for loc, item in lock.get("packages", {}).items():
                    if not loc or not isinstance(item, dict) or not item.get("version"):
                        continue
                    package = item.get("name") or loc.rsplit("node_modules/", 1)[-1]
                    packages.append({"type": "library", "name": package, "version": item["version"],
                                     "properties": [{"name": "veritask:lockfile", "value": name}]})
    return {"targetSha256": target, "files": sorted(files, key=lambda f: f["path"]),
            "skipped": skipped, "sbom": {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                                            "components": packages},
            "limitations": ["npm lockfile v2/v3 inventory only; not a vulnerability scan or complete multilingual SBOM.",
                            "Archive digest identifies exact ZIP bytes; local manifest may differ from scanner's filtered manifest."]}

def sarif(path, target):
    raw = read_bounded(path)
    data = json.loads(raw)
    if data.get("version") != "2.1.0":
        raise ValueError("Expected SARIF 2.1.0")
    candidates, artifacts = [], []
    for index, run in enumerate(data.get("runs", [])):
        driver = run.get("tool", {}).get("driver", {})
        name = str(driver.get("name") or "unknown")[:200]
        version = str(driver.get("semanticVersion") or driver.get("version") or "unknown")[:200]
        invocations = run.get("invocations", [])
        # Unknown execution status is not proof of completion. Require explicit tool success.
        completed = bool(invocations) and all(i.get("executionSuccessful") is True for i in invocations)
        artifacts.append({"label": f"SARIF run {index+1}", "sha256": digest(raw), "targetSha256": target,
                          "tool": name, "version": version, "status": "completed" if completed else "failed"})
        if not completed:
            continue
        for result in run.get("results", []):
            if len(candidates) >= 250:
                raise ValueError("Too many findings; split scope into smaller reports")
            rule = str(result.get("ruleId") or "unknown")[:200]
            # Do not import result messages/snippets (may contain secrets).
            locations = result.get("locations", [])
            location = locations[0].get("physicalLocation", {}) if locations else {}
            uri = location.get("artifactLocation", {}).get("uri", "unknown")
            try:
                uri = safe_path(uri)[:1000]
            except ValueError:
                uri = "external-or-absolute-location-omitted"
            line = location.get("region", {}).get("startLine")
            line = line if isinstance(line, int) and line > 0 else None
            # SARIF level is not CVSS severity. All imported results are review candidates.
            level = result.get("level", "warning")
            severity = {"error": "medium", "warning": "low", "note": "low", "none": "low"}.get(level, "low")
            key = digest(json.dumps([digest(raw), index, len(candidates), rule, uri, line]).encode())[:32]
            candidates.append({"id": "sarif-" + key, "source": name, "rule": rule, "severity": severity,
                               "path": uri, "line": line, "title": f"{name}: {rule}",
                               "impact": "Unreviewed tool candidate; inspect the original SARIF in the evidence vault.",
                               "remediation": "Determine actual impact, severity and correction during manual review."})
    return {"importedCandidates": candidates, "artifacts": artifacts}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zip", required=True, type=pathlib.Path)
    parser.add_argument("--sarif", type=pathlib.Path)
    args = parser.parse_args()
    try:
        if args.sarif:
            target = digest(read_bounded(args.zip, MAX_ARCHIVE))
            result = sarif(args.sarif, target)
        else:
            result = inventory(args.zip)
        print(json.dumps(result, indent=2, sort_keys=True))
    except (ValueError, OSError, zipfile.BadZipFile, RuntimeError, TypeError) as error:
        parser.exit(1, f"Evidence preparation failed: {error}\n")

if __name__ == "__main__":
    main()
