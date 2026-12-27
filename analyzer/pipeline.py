"""Machine-readable command reports with an explicit field allowlist."""
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from time import monotonic

from analyzer import __version__
from analyzer.diagnostics import file_issue


def ingestion_stats(result):
    return {name: {"indexed": data.get("ok", 0), "errors": data.get("err", 0),
                   "planned": sum(f.get("docs", 0) for f in data.get("files", [])) if result.get("dry_run") else None,
                   "skipped": bool(data.get("skipped"))}
            for name, data in result.get("sources", {}).items()}


def execute(args, action):
    args.metrics = {}
    if args.command == "elk" and args.elk_action == "ingest":
        args.metrics["action"] = "ingest"
    if not args.report:
        return action(args)
    path = args.report
    if (Path(args.output_dir) / "findings").resolve() in path.resolve().parents:
        print("Choose a report path outside the findings directory.", file=sys.stderr)
        return 1
    started = monotonic()
    report = {"version": __version__, "command": args.command, "case": args.case_id,
              "started": datetime.now(timezone.utc).isoformat(), "dry_run": bool(getattr(args, "dry_run", False))}
    # Reserve the file before any expensive or remote work. Never overwrite an existing report.
    if path.suffix.lower() != ".json" or path.name.startswith("image.vmem_"):
        print("Use a new .json report filename outside the evidence exports.", file=sys.stderr)
        return 1
    if path.parent == Path(args.output_dir):
        path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        code = 1
        try:
            code = action(args)
        except OSError as exc:
            print(file_issue(exc), file=sys.stderr)
        except KeyboardInterrupt:
            code = 130
        finally:
            report.update(args.metrics)
            report.update(exit_code=code, seconds=round(monotonic() - started, 3),
                          host=args.host_id, status="interrupted" if code == 130 else
                          "failed" if code else "partial" if report.get("partial") else "completed")
            json.dump(report, stream, indent=2)
            stream.write("\n")
    return code
