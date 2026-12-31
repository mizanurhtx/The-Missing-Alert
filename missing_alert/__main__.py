"""python -m missing_alert [check|serve|sample|convert]"""
import argparse
import json
from pathlib import Path
import sys

from pydantic import ValidationError

from . import __version__
from .engine import SLA, replay, run
from .reports import junit, markdown
from .rules import RULES, load
from .schema import read_suite
from .twin import PROFILES, scenario


def parser():
    p = argparse.ArgumentParser(prog="python -m missing_alert")
    p.add_argument("--version", action="version", version=__version__)
    commands = p.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="Run a CI gate on a profile or suite")
    src = check.add_mutually_exclusive_group()
    src.add_argument("--profile", choices=PROFILES, default="baseline")
    src.add_argument("--suite", type=Path)
    check.add_argument("--observations", type=Path, help="Join a reviewed SIEM outcome CSV by case ID and rule")
    check.add_argument("--rules", type=Path, default=RULES)
    check.add_argument("--repair", action="store_true", help="Accept src_ip alias in an imported suite")
    check.add_argument("--max-lag-seconds", type=int, default=SLA, metavar="N",
                       help=f"Accept receipt at most N seconds after event time (default {SLA})")
    check.add_argument("--out", type=Path, help="Output directory for JSON, Markdown and JUnit")
    serve = commands.add_parser("serve", help="Start the loopback dashboard")
    serve.add_argument("--port", type=int, default=8765, choices=None)
    serve.add_argument("--open", action="store_true", help="Open dashboard in browser")
    sample = commands.add_parser("sample", help="Print a synthetic suite to standard output")
    sample.add_argument("profile", choices=PROFILES, nargs="?", default="baseline")
    convert = commands.add_parser("convert", help="Convert a sanitized Windows Security CSV to a suite")
    convert.add_argument("csv", type=Path)
    convert.add_argument("--rule", choices=["failed_logons", "many_accounts"], required=True)
    convert.add_argument("--expect", choices=["alert", "quiet"], required=True)
    convert.add_argument("--count", type=int, required=True, help="Expected unique event count from source")
    for exporter in (sample, convert):
        exporter.add_argument("--output", type=Path, help="Create a new UTF-8 JSON file")
    return p


def main(argv=None):
    p = parser()
    args = p.parse_args(argv)
    try:
        if args.command == "serve":
            import uvicorn
            if not 1 <= args.port <= 65535:
                p.error("Port must be in 1..65535")
            from .api import create_app
            app = create_app()
            if args.open:
                from threading import Timer
                import webbrowser
                Timer(1.2, webbrowser.open, args=(f"http://127.0.0.1:{args.port}/",)).start()
            uvicorn.run(app, host="127.0.0.1", port=args.port, proxy_headers=False)
            return 0
        if args.command == "sample":
            suite = scenario(args.profile)
        elif args.command == "convert":
            from .windows import convert
            suite = convert(args.csv, args.rule, args.expect == "alert", args.count)
        else:
            rules = load(args.rules)
            if args.suite:
                suite = read_suite(args.suite)
                if args.observations:
                    from .observations import join
                    suite = join(suite, args.observations)
                report = replay(suite, repair=args.repair, ruleset=rules, max_lag=args.max_lag_seconds)
            else:
                if args.repair or args.observations:
                    p.error("--repair and --observations require --suite")
                report = run(args.profile, rules, max_lag=args.max_lag_seconds)
            s = report["summary"]
            print(f'{report["name"]} | {s["passed"]}/{s["total"]} passed | '
                  f'{s["missed"]} missed | {s["unexpected"]} unexpected | '
                  f'{s["siem_mismatches"]} SIEM discrepancies')
            for r in report["results"]:
                if r["issues"]:
                    print(f'{r["id"]} {r["verdict"]} | {", ".join(r["issues"])}')
            if args.out:
                args.out.mkdir(parents=True, exist_ok=True)
                outputs = {
                    args.out / "report.json": json.dumps(report, indent=2),
                    args.out / "report.md": markdown(report),
                    args.out / "junit.xml": junit(report),
                }
                # Check every destination before touching the first report.
                inputs = (args.suite, args.observations)
                for target in outputs:
                    if target.is_symlink() or (target.exists() and not target.is_file()):
                        raise ValueError(f"Expected a regular report file at {target}")
                    if target.exists() and any(src and target.samefile(src) for src in inputs):
                        raise ValueError(f"Report would overwrite evidence at {target}")
                for target, content in outputs.items():
                    target.write_text(content, encoding="utf-8")
            return int(not report["ok"])
        data = suite.model_dump_json(exclude_none=True)
        if args.output:
            with args.output.open("x", encoding="utf-8") as target:
                target.write(data)
        else:
            print(data)
        return 0
    except ValidationError as exc:
        print(f"Invalid suite, {exc.error_count()} validation error(s). Check docs/INPUT.md.", file=sys.stderr)
    except (OSError, ValueError) as exc:
        print(f"Input or configuration error: {exc}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
