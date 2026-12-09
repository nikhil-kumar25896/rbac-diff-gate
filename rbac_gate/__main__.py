"""Compare two complete bundles of rendered Kubernetes manifests."""

import argparse
import json
from pathlib import Path
import sys

from .engine import EvaluationError, evaluate
from .loader import InputError, load_snapshot


def _text(value):
    """Keep each field on one terminal line, including untrusted object identifiers."""
    return json.dumps(value, ensure_ascii=True)[1:-1]


def read_input(side, path):
    try:
        return load_snapshot(path)
    except (InputError, OSError) as exc:
        raise InputError(f"{side} snapshot: {exc}") from None


def print_report(report, output_format):
    if output_format == "json":
        print(json.dumps(report, ensure_ascii=True, indent=2))
        return
    if report["decision"] == "error":
        print(f"ERROR  {_text(report['error'])}", file=sys.stderr)
        return
    findings = report["findings"]
    if not findings:
        print("PASS  No new service-account grants matched the sensitive permission catalog.")
        return
    label = "grant" if len(findings) == 1 else "grants"
    print(f"BLOCK  {len(findings)} new sensitive {label}")
    for row in findings:
        group = _text(row["apiGroup"]) or "core"
        target = _text(row["resource"])
        print(f"  {_text(row['risk'])}  {_text(row['subject'])}")
        print(f"    {_text(row['verb'])} {group}/{target}  "
              f"scope={_text(row['namespace'])}  resourceName={_text(row['resourceName'])}")
        for path in row["via"]:
            print(f"    via {_text(path)}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path, help="complete before snapshot (file or directory)")
    parser.add_argument("head", type=Path, help="complete proposed snapshot (file or directory)")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)
    try:
        before = read_input("base", args.base)
        after = read_input("proposed", args.head)
        findings = evaluate(before, after)
    except (InputError, EvaluationError, OSError) as exc:
        print_report({"schemaVersion": 1, "decision": "error", "error": str(exc)}, args.format)
        return 2
    decision = "block" if findings else "pass"
    print_report({"schemaVersion": 1, "decision": decision, "findings": findings}, args.format)
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
