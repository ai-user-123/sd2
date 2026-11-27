"""
main.py
--------
Orchestrates the full workflow for one or more targets:

  1. (optional) SAST: static-scan a local source checkout of the app
  2. (optional) DAST: dynamically test a locally running instance of the app
  3. Combine results into a single HTML report

Usage examples
--------------
Scan one app, source only:
    python main.py --name "Crow" --source /path/to/crow/checkout

Scan one app, running instance only:
    python main.py --name "Drogon demo" --url http://127.0.0.1:8080

Scan one app, both, with a config file describing many apps at once:
    python main.py --config apps.json

apps.json format:
[
  {"name": "Crow", "source": "/path/to/crow", "url": "http://127.0.0.1:18080"},
  {"name": "Drogon", "source": "/path/to/drogon", "url": "http://127.0.0.1:8080"}
]

List the 20 suggested open-source targets:
    python main.py --list-targets
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Dict, List, Optional

from sast_scanner import run_sast, findings_to_dicts as sast_dicts
from dast_scanner import run_dast, findings_to_dicts as dast_dicts
from report_generator import build_report
import targets as target_catalog


def scan_one(name: str, source: Optional[str], url: Optional[str],
             i_am_authorized: bool, skip_verb_check: bool = False) -> Dict[str, list]:
    result: Dict[str, list] = {"sast": [], "dast": []}

    if source:
        print(f"[{name}] Running SAST on: {source}")
        try:
            findings = run_sast(source)
            result["sast"] = sast_dicts(findings)
            print(f"[{name}] SAST findings: {len(findings)}")
        except Exception as e:
            print(f"[{name}] SAST error: {e}", file=sys.stderr)

    if url:
        print(f"[{name}] Running DAST on: {url}")
        try:
            findings = run_dast(url, i_am_authorized=i_am_authorized, skip_verb_check=skip_verb_check)
            result["dast"] = dast_dicts(findings)
            print(f"[{name}] DAST findings: {len(findings)}")
        except PermissionError as e:
            print(f"[{name}] DAST refused: {e}", file=sys.stderr)
        except Exception as e:
            print(f"[{name}] DAST error: {e}", file=sys.stderr)

    return result


def main() -> None:
    ap = argparse.ArgumentParser(description="SAST+DAST orchestrator for C++ web applications")
    ap.add_argument("--name", help="Name of a single app to scan")
    ap.add_argument("--source", help="Path to local C/C++ source checkout (enables SAST)")
    ap.add_argument("--url", help="Base URL of a locally running instance (enables DAST), e.g. http://127.0.0.1:8080")
    ap.add_argument("--config", help="JSON file describing multiple apps: [{name, source, url}, ...]")
    ap.add_argument("--i-am-authorized", action="store_true",
                     help="Confirm you are authorized to DAST-test a non-local target")
    ap.add_argument("--skip-verb-check", action="store_true",
                     help="Skip the HTTP TRACE/verb-tampering check (some minimal servers mishandle it)")
    ap.add_argument("--output", default="security_report.html", help="Path to write the HTML report")
    ap.add_argument("--list-targets", action="store_true", help="Print the 20 suggested open-source targets and exit")
    args = ap.parse_args()

    if args.list_targets:
        target_catalog.print_table()
        return

    apps: List[dict] = []
    if args.config:
        with open(args.config) as f:
            apps = json.load(f)
    elif args.name:
        apps = [{"name": args.name, "source": args.source, "url": args.url}]
    else:
        ap.error("Provide --config, or --name with --source/--url, or --list-targets")

    all_results: Dict[str, Dict[str, list]] = {}
    for app in apps:
        all_results[app["name"]] = scan_one(
            app["name"], app.get("source"), app.get("url"),
            args.i_am_authorized, args.skip_verb_check
        )

    out_path = build_report(all_results, args.output)
    print(f"\nReport written to: {out_path}")


if __name__ == "__main__":
    main()
