#!/usr/bin/env python3
"""
Extract the full set of method schemas from wecom-cli.

Pipeline:
  ① 13 calls to `wecom-cli <service> --schema`  → catalog (dotted method names + skills)
  ② N  calls to `wecom-cli <path...> --schema`  → full JSON Schema for each method
  ③ Write to disk + print summary statistics

Key finding: methods[].name in the service-level schema is a dotted path (e.g. calendar.schedules.cancel).
split('.') gives the CLI arguments directly, so there is no need to walk the --help tree recursively.

Usage:
  python3 extract-schemas.py [output_dir]
"""
import json
import os
import subprocess
import sys

SERVICES = [
    "calendar", "chat", "contact", "disk", "doc", "mail", "media",
    "message", "meeting", "sheet", "smartpage", "smartsheet", "todo",
]
CLI = os.environ.get("WECOM_CLI", "wecom-cli")
TIMEOUT = 15


def run_schema(args):
    """Run wecom-cli ... --schema and return (dict|None, error message). Hard timeout, stdin closed."""
    try:
        p = subprocess.run(
            [CLI, *args, "--schema"],
            capture_output=True, text=True,
            timeout=TIMEOUT, stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        return None, f"timeout>{TIMEOUT}s"
    except FileNotFoundError:
        sys.exit(f"{CLI} not found. Run npm install -g @wecom/cli first and make sure the platform package is installed")
    if p.returncode != 0:
        return None, f"exit={p.returncode} {p.stderr.strip()[:80]}"
    try:
        return json.loads(p.stdout), None
    except json.JSONDecodeError as e:
        return None, f"not JSON: {e}"


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else "schemas"
    os.makedirs(os.path.join(outdir, "methods"), exist_ok=True)

    catalog = {"services": {}, "methods": [], "skills": []}
    failures = []

    # ① Service catalog
    for svc in SERVICES:
        d, err = run_schema([svc])
        if err:
            failures.append((svc, err))
            continue
        methods = d.get("methods", [])
        skills = d.get("skills", [])
        catalog["services"][svc] = {
            "description": d.get("description", ""),
            "method_names": [m["name"] for m in methods],
            "skills": skills,
        }
        catalog["skills"].extend(skills)
        catalog["methods"].extend(methods)

    # ② Full schema for each method
    detail = {}
    for m in catalog["methods"]:
        name = m["name"]
        d, err = run_schema(name.split("."))
        if err:
            failures.append((name, err))
            continue
        detail[name] = d
        with open(os.path.join(outdir, "methods", f"{name}.json"), "w") as f:
            json.dump(d, f, ensure_ascii=False, indent=2)

    with open(os.path.join(outdir, "catalog.json"), "w") as f:
        json.dump(catalog, f, ensure_ascii=False, indent=2)

    # ③ Summary
    sizes = {n: len(json.dumps(d, ensure_ascii=False)) for n, d in detail.items()}
    total = sum(sizes.values())
    print(f"services {len(catalog['services'])}  methods in catalog {len(catalog['methods'])}  "
          f"full schemas fetched {len(detail)}  skills {len(set(catalog['skills']))}")
    print(f"schema total {total/1024:.0f} KB  average {total/max(len(sizes),1)/1024:.1f} KB")
    print("\nTop 15 by size (large schemas to avoid when choosing the Tier1 list):")
    for n, s in sorted(sizes.items(), key=lambda kv: -kv[1])[:15]:
        print(f"  {s/1024:6.1f} KB  {n}")
    if failures:
        print(f"\n{len(failures)} failures:")
        for n, e in failures:
            print(f"  {n}: {e}")


if __name__ == "__main__":
    main()
