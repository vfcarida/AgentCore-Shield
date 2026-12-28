#!/usr/bin/env python3
"""Fail a security scan on findings that are not in a reviewed baseline.

A scanner that fails on every old finding is turned off. A scanner that never fails is not a control. This script sits
between: findings that someone has read, explained and dated are listed in ``security/``, and the scan fails on

* a finding that is not in the baseline (new),
* a baseline entry whose ``reviewBy`` date has passed (the explanation has to be read again).

A baseline entry that no longer matches a finding is reported as a warning: remove it.

    pnpm audit --prod --json > audit.json
    python3 scripts/security_baseline.py js --report audit.json --baseline security/js-audit-baseline.json

    checkov -d infra/terraform --framework terraform --soft-fail -o json > checkov.json
    python3 scripts/security_baseline.py checkov --report checkov.json --baseline security/checkov-baseline.json

    pip-audit -r requirements.txt --no-deps --disable-pip -f json -o pip-audit.json
    python3 scripts/security_baseline.py python --report pip-audit.json --baseline security/python-audit-baseline.json

Exit code 0 when the scan passes, 1 when it fails, 2 for a file that cannot be read.
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

SEVERITIES = ("low", "moderate", "high", "critical")


@dataclass
class Result:
    """What a comparison found."""

    new: list[str] = field(default_factory=list)
    expired: list[str] = field(default_factory=list)
    stale: list[str] = field(default_factory=list)

    @property
    def failed(self) -> bool:
        return bool(self.new or self.expired)


def _load(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"cannot read {path}: {exc}") from exc


def _review_date(value: Any, name: str) -> date:
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        raise SystemExit(f"{name}: reviewBy must be a date like 2027-03-17") from None


# ---- pnpm audit ---------------------------------------------------------------------------------------------------


def js_findings(report: dict[str, Any], min_severity: str) -> dict[str, str]:
    """Return ``{advisory id: "package (severity)"}`` of the advisories at or above ``min_severity``."""
    floor = SEVERITIES.index(min_severity)
    found: dict[str, str] = {}
    for advisory in (report.get("advisories") or {}).values():
        severity = str(advisory.get("severity", "")).lower()
        if severity not in SEVERITIES or SEVERITIES.index(severity) < floor:
            continue
        key = str(advisory.get("github_advisory_id") or advisory.get("id"))
        found[key] = f"{advisory.get('module_name')} ({severity})"
    return found


def compare_js(report: dict[str, Any], baseline: dict[str, Any], today: date) -> Result:
    """Compare a ``pnpm audit --json`` report with the baseline."""
    entries: dict[str, dict[str, Any]] = baseline.get("entries", {})
    found = js_findings(report, str(baseline.get("minSeverity", "high")))
    result = Result()
    for key, what in sorted(found.items()):
        if key not in entries:
            result.new.append(f"{key} {what}")
    for key, entry in sorted(entries.items()):
        if not str(entry.get("reason", "")).strip():
            raise SystemExit(f"{key}: a baseline entry needs a reason")
        if _review_date(entry.get("reviewBy"), key) < today:
            result.expired.append(f"{key} {entry.get('package', '')} (review by {entry['reviewBy']})")
        if key not in found:
            result.stale.append(key)
    return result


# ---- pip-audit ----------------------------------------------------------------------------------------------------


def python_findings(report: dict[str, Any]) -> dict[str, tuple[set[str], str]]:
    """Return ``{advisory id: ({the id and its aliases}, "package version")}`` of the known vulnerabilities."""
    found: dict[str, tuple[set[str], str]] = {}
    for dep in report.get("dependencies") or []:
        for vuln in dep.get("vulns") or []:
            ids = {str(vuln["id"]), *map(str, vuln.get("aliases") or [])}
            found[str(vuln["id"])] = (ids, f"{dep.get('name')} {dep.get('version')}")
    return found


def compare_python(report: dict[str, Any], baseline: dict[str, Any], today: date) -> Result:
    """Compare a ``pip-audit -f json`` report with the baseline. An entry matches the advisory id or any alias of it."""
    entries: dict[str, dict[str, Any]] = baseline.get("entries", {})
    found = python_findings(report)
    result = Result()
    matched: set[str] = set()
    for key, (ids, what) in sorted(found.items()):
        hit = ids & entries.keys()
        if hit:
            matched |= hit
        else:
            result.new.append(f"{key} {what}")
    for key, entry in sorted(entries.items()):
        if not str(entry.get("reason", "")).strip():
            raise SystemExit(f"{key}: a baseline entry needs a reason")
        if _review_date(entry.get("reviewBy"), key) < today:
            result.expired.append(f"{key} {entry.get('package', '')} (review by {entry['reviewBy']})")
        if key not in matched:
            result.stale.append(key)
    return result


# ---- checkov ------------------------------------------------------------------------------------------------------


def checkov_findings(report: Any) -> set[tuple[str, str]]:
    """Return ``{(check id, resource)}`` of the failed Terraform checks."""
    reports = report if isinstance(report, list) else [report]
    found: set[tuple[str, str]] = set()
    for item in reports:
        if item.get("check_type") not in (None, "terraform"):
            continue
        for check in (item.get("results") or {}).get("failed_checks", []):
            found.add((str(check["check_id"]), str(check["resource"])))
    return found


def compare_checkov(report: Any, baseline: dict[str, Any], today: date) -> Result:
    """Compare a checkov JSON report with the baseline."""
    checks: dict[str, dict[str, Any]] = baseline.get("checks", {})
    found = checkov_findings(report)
    accepted = {(cid, res) for cid, entry in checks.items() for res in entry.get("resources", [])}
    result = Result()
    for cid, res in sorted(found - accepted):
        result.new.append(f"{cid} {res}")
    for cid, entry in sorted(checks.items()):
        if not str(entry.get("reason", "")).strip():
            raise SystemExit(f"{cid}: a baseline entry needs a reason")
        if _review_date(entry.get("reviewBy"), cid) < today:
            result.expired.append(f"{cid} (review by {entry['reviewBy']})")
    for cid, res in sorted(accepted - found):
        result.stale.append(f"{cid} {res}")
    return result


# ---- the command line ---------------------------------------------------------------------------------------------


def report(result: Result, label: str) -> int:
    """Print the result as GitHub annotations and return the exit code."""
    for line in result.new:
        print(f"::error title={label}: new finding::{line}")
    for line in result.expired:
        print(f"::error title={label}: review date passed::{line}")
    for line in result.stale:
        print(f"::warning title={label}: no longer found, remove it from the baseline::{line}")
    print(f"{label}: {len(result.new)} new, {len(result.expired)} past their review date, {len(result.stale)} no longer found")
    return 1 if result.failed else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("scan", choices=("js", "python", "checkov"))
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--today", type=date.fromisoformat, default=None, help="For tests: the date to compare review dates with.")
    args = parser.parse_args(argv)
    today = args.today or date.today()
    data, baseline = _load(args.report), _load(args.baseline)
    if args.scan == "js":
        return report(compare_js(data, baseline, today), "pnpm audit")
    if args.scan == "python":
        return report(compare_python(data, baseline, today), "pip-audit")
    return report(compare_checkov(data, baseline, today), "checkov")


if __name__ == "__main__":
    sys.exit(main())
