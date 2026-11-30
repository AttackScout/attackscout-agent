#!/usr/bin/env python3
"""Validate attackscout-agent reports against their schemas.

Usage: python scripts/validate-reports.py DIR [SARIF_SCHEMA]

- *.json files are checked against docs/report.schema.json;
- *.sarif files are checked against the SARIF 2.1.0 schema (downloaded from
  json.schemastore.org when SARIF_SCHEMA is not given), then against the rules
  of GitHub code scanning: every result points to a declared rule, and
  security-severity is a number between 0 and 10.

Needs the "jsonschema" package (pip install jsonschema). Exit code 0 when
every report is valid, 1 otherwise.
"""
import json
import pathlib
import sys
import urllib.request

import jsonschema

SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
ROOT = pathlib.Path(__file__).resolve().parent.parent


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def github_rules(sarif):
    errors = []
    for run in sarif.get("runs", []):
        rules = {r["id"]: r for r in run["tool"]["driver"].get("rules", [])}
        for rule in rules.values():
            sev = rule.get("properties", {}).get("security-severity")
            if sev is not None:
                try:
                    if not 0 <= float(sev) <= 10:
                        raise ValueError
                except ValueError:
                    errors.append(f"rule {rule['id']}: security-severity {sev!r}")
        for i, res in enumerate(run.get("results", [])):
            if res.get("ruleId") not in rules:
                errors.append(f"result {i}: unknown rule {res.get('ruleId')!r}")
            if not res.get("locations"):
                errors.append(f"result {i}: no location")
    return errors


def main():
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    directory = pathlib.Path(sys.argv[1])
    report_schema = load(ROOT / "docs" / "report.schema.json")
    if len(sys.argv) > 2:
        sarif_schema = load(sys.argv[2])
    else:
        with urllib.request.urlopen(SARIF_SCHEMA_URL, timeout=30) as r:
            sarif_schema = json.load(r)
    checkers = {
        ".json": jsonschema.Draft202012Validator(report_schema, format_checker=jsonschema.FormatChecker()),
        ".sarif": jsonschema.Draft7Validator(sarif_schema),
    }
    failed, count = 0, 0
    for path in sorted(directory.iterdir()):
        checker = checkers.get(path.suffix)
        if checker is None:
            continue
        count += 1
        doc = load(path)
        errors = [f"{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in checker.iter_errors(doc)]
        if path.suffix == ".sarif":
            errors += github_rules(doc)
        if errors:
            failed += 1
            print(f"FAIL {path.name}")
            for e in errors[:20]:
                print(f"  {e}")
        else:
            print(f"ok   {path.name}")
    if count == 0:
        print(f"no report in {directory}", file=sys.stderr)
        return 1
    print(f"{count - failed}/{count} reports valid")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
