"""Command-line interface for ``py314_showcase``.

Usage:
    python -m py314_showcase probe [--json out.json]
    python -m py314_showcase demo-tstrings [--json out.json]
    python -m py314_showcase run [--quick] [--json out.json] [--md out.md] [--html docs/report.html]
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import List, Optional

from .benchmarks import run_all_benchmarks
from .probe import format_probe_terminal, run_probe
from .report import render_html, render_json, render_markdown, render_terminal
from .tstrings import format_tstrings_terminal, run_tstrings_demo


def _write_text(path_str: str, content: str) -> pathlib.Path:
    dest = pathlib.Path(path_str)
    if dest.parent and str(dest.parent) not in ("", "."):
        dest.parent.mkdir(parents=True, exist_ok=True)
    # Use open(..., newline="\n") instead of Path.write_text(newline=...),
    # which was only added in Python 3.10.
    with dest.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    return dest


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="py314-showcase",
        description=(
            "Version-aware modern Python & 3.14-readiness benchmark suite "
            "(pure stdlib, 3.9+, explicit [NATIVE] vs [COMPAT BACKPORT] reporting)."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_probe = sub.add_parser("probe", help="Inspect runtime capabilities and GIL status.")
    p_probe.add_argument("--json", metavar="PATH", help="Write probe output as JSON.")

    p_tstr = sub.add_parser("demo-tstrings", help="Run PEP 750 safe HTML/SQL template demo.")
    p_tstr.add_argument("--json", metavar="PATH", help="Write demo output as JSON.")
    p_tstr.add_argument(
        "--iters",
        type=int,
        default=3000,
        help="Throughput micro-benchmark iterations (default: 3000).",
    )

    p_run = sub.add_parser("run", help="Run all 5 benchmarks and emit reports.")
    p_run.add_argument("--quick", action="store_true", help="Run faster CI-friendly workload sizes.")
    p_run.add_argument("--json", metavar="PATH", help="Write py314.showcase/v1 JSON report.")
    p_run.add_argument("--md", metavar="PATH", help="Write Markdown summary report.")
    p_run.add_argument("--html", metavar="PATH", help="Write zero-CDN standalone HTML report.")
    p_run.add_argument("--quiet", action="store_true", help="Suppress terminal summary output.")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "probe":
            probe = run_probe()
            print(format_probe_terminal(probe))
            if args.json:
                dest = _write_text(
                    args.json,
                    json.dumps(probe.to_dict(), indent=2, allow_nan=False) + "\n",
                )
                print(f"Wrote JSON probe: {dest}")
            return 0

        if args.command == "demo-tstrings":
            result = run_tstrings_demo(throughput_iters=args.iters)
            print(format_tstrings_terminal(result))
            if args.json:
                dest = _write_text(
                    args.json,
                    json.dumps(result, indent=2, allow_nan=False) + "\n",
                )
                print(f"Wrote JSON demo: {dest}")
            return 0 if result["all_checks_passed"] else 1

        if args.command == "run":
            report = run_all_benchmarks(quick=bool(args.quick))
            if not args.quiet:
                print(render_terminal(report), end="")
            if args.json:
                dest = _write_text(args.json, render_json(report))
                if not args.quiet:
                    print(f"Wrote JSON report: {dest}")
            if args.md:
                dest = _write_text(args.md, render_markdown(report))
                if not args.quiet:
                    print(f"Wrote Markdown report: {dest}")
            if args.html:
                dest = _write_text(args.html, render_html(report))
                if not args.quiet:
                    print(f"Wrote HTML report: {dest}")
            return 0 if all(report["verification"].values()) else 1

        parser.error(f"Unknown command: {args.command}")
        return 2  # pragma: no cover
    except (OSError, ValueError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
