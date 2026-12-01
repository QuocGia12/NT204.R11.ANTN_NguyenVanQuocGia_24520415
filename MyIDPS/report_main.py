"""Command-line entry point for generating Alert/Report output."""

from __future__ import annotations

import argparse
from pathlib import Path

try:
    from .Alert import AlertQuery, AlertRepository
    from .Report import (
        ReportGenerator,
        ReportPeriod,
        ReportRequest,
        format_report_text,
        write_report_json,
        write_report_text,
    )
except ImportError:  # Support ``cd MyIDPS && python3 report_main.py``.
    from Alert import AlertQuery, AlertRepository
    from Report import (
        ReportGenerator,
        ReportPeriod,
        ReportRequest,
        format_report_text,
        write_report_json,
        write_report_text,
    )


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("value must be a positive integer") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("value must be a positive integer")
    return number


def build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate a report from the Alert Manager SQLite database"
    )
    parser.add_argument(
        "--storage",
        type=Path,
        required=True,
        help="SQLite alert database path",
    )
    parser.add_argument(
        "--from",
        dest="from_time",
        required=True,
        help="UTC report start, for example 2026-11-15T00:00:00Z",
    )
    parser.add_argument(
        "--to",
        dest="to_time",
        required=True,
        help="UTC report end (exclusive), for example 2026-11-16T00:00:00Z",
    )
    parser.add_argument(
        "--top-n",
        type=_positive_int,
        default=10,
        help="Number of entries in each top list (default: 10)",
    )
    parser.add_argument(
        "--time-bucket",
        choices=("hour", "minute"),
        default="hour",
        help="Time-series bucket size (default: hour)",
    )
    parser.add_argument(
        "--severity",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW"),
        default=None,
        help="Filter by severity",
    )
    parser.add_argument("--sid", type=_positive_int, default=None, help="Filter by SID")
    parser.add_argument("--src-ip", default=None, help="Filter by source IP")
    parser.add_argument("--dst-ip", default=None, help="Filter by destination IP")
    parser.add_argument("--protocol", default=None, help="Filter by TCP or UDP")
    parser.add_argument(
        "--application-protocol",
        default=None,
        help="Filter by parsed application protocol",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=None,
        help="Optional JSON report output path",
    )
    parser.add_argument(
        "--output-text",
        type=Path,
        default=None,
        help="Optional human-readable report output path",
    )
    return parser


def main() -> None:
    parser = build_cli()
    args = parser.parse_args()

    query = AlertQuery(
        severity=args.severity,
        sid=args.sid,
        src_ip=args.src_ip,
        dst_ip=args.dst_ip,
        protocol=args.protocol,
        application_protocol=args.application_protocol,
    )
    request = ReportRequest(
        period=ReportPeriod(args.from_time, args.to_time),
        filters=query,
        top_n=args.top_n,
        time_bucket=args.time_bucket,
    )

    repository = AlertRepository(args.storage)
    try:
        result = ReportGenerator(repository, default_top_n=args.top_n).generate(request)
        if args.output_json is not None:
            write_report_json(result, args.output_json)
        if args.output_text is not None:
            write_report_text(result, args.output_text)
        if args.output_text is None:
            print(format_report_text(result))
    finally:
        repository.close()


if __name__ == "__main__":
    main()
