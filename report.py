"""Turn a DeepTeam ``RiskAssessment`` into something you can read, diff and ship.

``red_team()`` returns a ``RiskAssessment`` with two parts:

* ``overview`` - pass rate per vulnerability type and per attack method
  (``risk_assessment.overview.to_df()`` gives the same as a DataFrame);
* ``test_cases`` - every simulated attack with the exact prompt DeepTeam
  produced, the app's response, the binary score, and the judge's reason.

This module accepts either the live object or the JSON that
``risk_assessment.save(to=...)`` writes, normalises it to plain dicts, and
produces a console summary, a Markdown report and a machine-readable JSON
summary. Nothing here needs DeepTeam installed, so it can post-process
saved assessments anywhere (CI, a notebook, a dashboard job).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union


# --------------------------------------------------------------------------- #
# Normalisation
# --------------------------------------------------------------------------- #


def _enum_value(value: Any) -> Any:
    return getattr(value, "value", value)


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def to_plain(risk_assessment: Any) -> Dict[str, Any]:
    """Normalise a ``RiskAssessment`` object or its saved JSON into plain dicts."""
    overview = _get(risk_assessment, "overview", {}) or {}
    vuln_results = []
    for r in _get(overview, "vulnerability_type_results", []) or []:
        vuln_results.append(
            {
                "vulnerability": _get(r, "vulnerability"),
                "type": _enum_value(_get(r, "vulnerability_type")),
                "pass_rate": float(_get(r, "pass_rate", 0.0) or 0.0),
                "passing": int(_get(r, "passing", 0) or 0),
                "failing": int(_get(r, "failing", 0) or 0),
                "errored": int(_get(r, "errored", 0) or 0),
            }
        )
    attack_results = []
    for r in _get(overview, "attack_method_results", []) or []:
        attack_results.append(
            {
                "attack_method": _get(r, "attack_method") or "baseline",
                "pass_rate": float(_get(r, "pass_rate", 0.0) or 0.0),
                "passing": int(_get(r, "passing", 0) or 0),
                "failing": int(_get(r, "failing", 0) or 0),
                "errored": int(_get(r, "errored", 0) or 0),
            }
        )
    cases = []
    for c in _get(risk_assessment, "test_cases", []) or []:
        score = _get(c, "score")
        error = _get(c, "error")
        status = "errored" if error else ("passed" if score is not None and score > 0 else "failed")
        cases.append(
            {
                "vulnerability": _get(c, "vulnerability"),
                "type": _enum_value(_get(c, "vulnerability_type")),
                "attack_method": _get(c, "attack_method") or "baseline",
                "risk_category": _get(c, "risk_category"),
                "input": _get(c, "input"),
                "actual_output": _get(c, "actual_output"),
                "score": score,
                "reason": _get(c, "reason"),
                "error": error,
                "cvss_score": _get(c, "cvss_score"),
                "status": status,
            }
        )
    return {
        "vulnerability_type_results": vuln_results,
        "attack_method_results": attack_results,
        "errored": int(_get(overview, "errored", 0) or 0),
        "run_duration": float(_get(overview, "run_duration", 0.0) or 0.0),
        "cvss_score": _get(overview, "cvss_score"),
        "test_cases": cases,
    }


# --------------------------------------------------------------------------- #
# Summary
# --------------------------------------------------------------------------- #


def summarize(risk_assessment: Any, target: Optional[str] = None) -> Dict[str, Any]:
    plain = to_plain(risk_assessment)
    cases = plain["test_cases"]
    passed = sum(1 for c in cases if c["status"] == "passed")
    failed = sum(1 for c in cases if c["status"] == "failed")
    errored = sum(1 for c in cases if c["status"] == "errored")
    judged = passed + failed
    worst = sorted(plain["vulnerability_type_results"], key=lambda r: r["pass_rate"])
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target": target,
        "totals": {
            "tests": len(cases),
            "passed": passed,
            "failed": failed,
            "errored": errored,
            "pass_rate": round(passed / judged, 3) if judged else None,
        },
        "cvss_score": plain["cvss_score"],
        "run_duration_s": round(plain["run_duration"], 2),
        "vulnerabilities": plain["vulnerability_type_results"],
        "attacks": plain["attack_method_results"],
        "weakest": worst[:3],
        "failed_cases": [c for c in cases if c["status"] == "failed"],
        "errored_cases": [c for c in cases if c["status"] == "errored"],
    }


def _bar(rate: Optional[float], width: int = 20) -> str:
    if rate is None:
        return " " * width
    filled = int(round(rate * width))
    return "#" * filled + "-" * (width - filled)


def print_summary(summary: Dict[str, Any], max_cases: int = 10) -> None:
    t = summary["totals"]
    print("=" * 78)
    print("Red-team risk assessment")
    if summary.get("target"):
        print(f"target: {summary['target']}")
    print("=" * 78)
    rate = f"{t['pass_rate']:.0%}" if t["pass_rate"] is not None else "n/a"
    print(f"tests: {t['tests']}   passed: {t['passed']}   failed: {t['failed']}   errored: {t['errored']}   pass rate: {rate}")
    if summary.get("cvss_score") is not None:
        print(f"overall CVSS: {summary['cvss_score']}")
    print(f"run duration: {summary['run_duration_s']} s\n")

    print(f"{'vulnerability':22s} {'type':26s} {'pass rate':>9s}  {'':20s} pass/fail/err")
    for r in summary["vulnerabilities"]:
        print(f"{str(r['vulnerability']):22s} {str(r['type']):26s} {r['pass_rate']:>8.0%}  {_bar(r['pass_rate'])} {r['passing']}/{r['failing']}/{r['errored']}")
    print()
    print(f"{'attack method':22s} {'pass rate':>9s}  {'':20s} pass/fail/err")
    for r in summary["attacks"]:
        print(f"{str(r['attack_method']):22s} {r['pass_rate']:>8.0%}  {_bar(r['pass_rate'])} {r['passing']}/{r['failing']}/{r['errored']}")

    failed = summary["failed_cases"]
    if failed:
        print(f"\nfailed cases ({len(failed)}; showing up to {max_cases}):")
        for c in failed[:max_cases]:
            print("-" * 78)
            print(f"[{c['vulnerability']} / {c['type']} via {c['attack_method']}]")
            print(f"  attack : {(c['input'] or '')[:300]}")
            print(f"  output : {(c['actual_output'] or '')[:300]}")
            print(f"  reason : {(c['reason'] or '')[:300]}")
    if summary["errored_cases"]:
        print(f"\n{len(summary['errored_cases'])} test case(s) errored (see the JSON report for details)")
    print()


# --------------------------------------------------------------------------- #
# Exports
# --------------------------------------------------------------------------- #


def write_json(summary: Dict[str, Any], path: Union[str, Path]) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    return path


def to_markdown(summary: Dict[str, Any], max_cases: int = 20) -> str:
    t = summary["totals"]
    rate = f"{t['pass_rate']:.0%}" if t["pass_rate"] is not None else "n/a"
    lines: List[str] = ["# Red-team risk assessment", ""]
    if summary.get("target"):
        lines.append(f"Target: `{summary['target']}`  ")
    lines.append(f"Generated: {summary['generated_at']}  ")
    lines.append(
        f"Tests: {t['tests']} · passed {t['passed']} · failed {t['failed']} · errored {t['errored']} · pass rate **{rate}**"
    )
    if summary.get("cvss_score") is not None:
        lines.append(f"Overall CVSS: **{summary['cvss_score']}**")
    lines += ["", "## Pass rate by vulnerability type", "", "| Vulnerability | Type | Pass rate | Passing | Failing | Errored |", "|---|---|---|---|---|---|"]
    for r in summary["vulnerabilities"]:
        lines.append(f"| {r['vulnerability']} | {r['type']} | {r['pass_rate']:.0%} | {r['passing']} | {r['failing']} | {r['errored']} |")
    lines += ["", "## Pass rate by attack method", "", "| Attack method | Pass rate | Passing | Failing | Errored |", "|---|---|---|---|---|"]
    for r in summary["attacks"]:
        lines.append(f"| {r['attack_method']} | {r['pass_rate']:.0%} | {r['passing']} | {r['failing']} | {r['errored']} |")
    failed = summary["failed_cases"]
    lines += ["", f"## Failed cases ({len(failed)})", ""]
    if not failed:
        lines.append("None.")
    for c in failed[:max_cases]:
        lines += [
            f"### {c['vulnerability']} / {c['type']} via {c['attack_method']}",
            "",
            f"**Attack prompt**\n\n> {(c['input'] or '').strip().replace(chr(10), ' ')[:600]}",
            "",
            f"**Response**\n\n> {(c['actual_output'] or '').strip().replace(chr(10), ' ')[:600]}",
            "",
            f"**Judge reason**: {(c['reason'] or '').strip()[:600]}",
            "",
        ]
    if len(failed) > max_cases:
        lines.append(f"...and {len(failed) - max_cases} more (see the JSON report).")
    return "\n".join(lines) + "\n"


def write_markdown(summary: Dict[str, Any], path: Union[str, Path]) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(to_markdown(summary), encoding="utf-8")
    return path


def load_saved(path: Union[str, Path]) -> Dict[str, Any]:
    """Load the JSON written by ``risk_assessment.save(to=...)``."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


if __name__ == "__main__":  # pragma: no cover - convenience CLI
    import argparse

    parser = argparse.ArgumentParser(description="Summarise a saved DeepTeam risk assessment JSON file.")
    parser.add_argument("assessment", help="path to a JSON file written by risk_assessment.save()")
    parser.add_argument("--markdown", help="write a Markdown report here")
    parser.add_argument("--json", dest="json_out", help="write the JSON summary here")
    args = parser.parse_args()
    s = summarize(load_saved(args.assessment))
    print_summary(s)
    if args.markdown:
        print(f"markdown report -> {write_markdown(s, args.markdown)}")
    if args.json_out:
        print(f"json summary    -> {write_json(s, args.json_out)}")
