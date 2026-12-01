import argparse 
from pathlib import Path 
try:
    from .Capturer_and_Parser.capture import process_pcap, process_interface
    from .Core_Engine import RuleLoader, RuleMatcher, RuleRepository
    from .Alert import AlertConfig, AlertManager
except ImportError:  # Support running main.py directly from the MyIDPS folder.
    from Capturer_and_Parser.capture import process_pcap, process_interface
    from Core_Engine import RuleLoader, RuleMatcher, RuleRepository
    from Alert import AlertConfig, AlertManager


def _positive_sid(value: str) -> int:
    try:
        sid = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("SID must be a positive integer") from exc
    if sid <= 0:
        raise argparse.ArgumentTypeError("SID must be a positive integer")
    return sid


'''
Các options cho CLI là: 
- --interface  
- --pcap 
- --output_packet, default is ./packet_result.json
- --output_application, default is ./application_result.json
- --rules, optional Snort rules file
- --output_detection, default is ./detection_result.json
- --alert-storage, optional SQLite alert database
- --output-alert, optional alert text output

Chỉ được sử dụng chính xác một trong 2 options interface và pcap 
'''
def build_CLI() -> argparse.ArgumentParser: 
    parser = argparse.ArgumentParser(
        description='The program for capturing and parsering packets, use --interface for live capturing or use --pcap for importing pcap file'
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--interface", help="Identify network interface for live capturing"
    )
    source.add_argument(
        "--pcap",
        type=Path, 
        help="Identify pcap file"
    )
    parser.add_argument(
        "--output_packet",
        type=Path,
        default=Path("./packet_result.json"),
        help="Identify output file for packet result, the default is packet_result.json"
    )
    parser.add_argument(
        "--output_application",
        type=Path,
        default=Path("./application_result.json"),
        help="Identify output file for application result, the default is application_result.json"
    )
    parser.add_argument(
        "--output_flow",
        type=Path,
        default=Path("./flow_result.json"),
        help="Identify output file for flow table result, the default is flow_result.json"
    )
    parser.add_argument(
        "--rules",
        type=Path,
        default=None,
        help="Identify the Snort .rules file; omit to disable detection",
    )
    parser.add_argument(
        "--output_detection",
        type=Path,
        default=Path("./detection_result.json"),
        help="Identify output file for detection events, the default is detection_result.json",
    )
    parser.add_argument(
        "--alert-storage",
        type=Path,
        default=None,
        help="SQLite path for Alert Manager; omit to disable alert persistence",
    )
    parser.add_argument(
        "--alert-min-severity",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW"),
        default=None,
        help="Keep alerts at or above this severity",
    )
    parser.add_argument(
        "--alert-suppress-sid",
        type=_positive_sid,
        action="append",
        default=[],
        help="Suppress one SID; may be supplied more than once",
    )
    parser.add_argument(
        "--alert-aggregation-window",
        type=float,
        default=None,
        help="Aggregation window in seconds; must be positive",
    )
    parser.add_argument(
        "--alert-no-aggregation",
        action="store_true",
        help="Store every accepted detection as a separate alert group",
    )
    parser.add_argument(
        "--output-alert",
        type=Path,
        default=None,
        help="Optional text file receiving accepted alert lines",
    )
    return parser 

def main(): 
    CLI = build_CLI()
    args = CLI.parse_args()

    alert_options_used = (
        args.alert_min_severity is not None
        or bool(args.alert_suppress_sid)
        or args.alert_aggregation_window is not None
        or args.alert_no_aggregation
        or args.output_alert is not None
    )
    if args.alert_storage is None and alert_options_used:
        CLI.error("alert options require --alert-storage")
    if (
        args.alert_aggregation_window is not None
        and args.alert_aggregation_window <= 0
    ):
        CLI.error("--alert-aggregation-window must be positive")

    repository = None
    if args.rules is not None:
        report = RuleLoader().load(args.rules)
        repository = RuleRepository(report.rules)
    matcher = RuleMatcher()
    alert_manager = None
    if args.alert_storage is not None:
        alert_config = AlertConfig(
            storage_path=str(args.alert_storage),
            min_severity=args.alert_min_severity,
            suppressed_sids=frozenset(args.alert_suppress_sid),
            aggregation_enabled=not args.alert_no_aggregation,
            aggregation_window_seconds=(
                args.alert_aggregation_window
                if args.alert_aggregation_window is not None
                else 300.0
            ),
            alert_output_path=(
                str(args.output_alert) if args.output_alert is not None else None
            ),
        )
        alert_manager = AlertManager(alert_config)

    try:
        with (
            open(str(args.output_packet), "w") as output_packet,
            open(str(args.output_application), "w") as output_application,
            open(str(args.output_flow), "w") as output_flow,
            open(str(args.output_detection), "w") as output_detection,
        ):
            if args.interface:
                process_interface(
                    interface=args.interface,
                    output_packet=output_packet,
                    output_application=output_application,
                    output_flow=output_flow,
                    output_detection=output_detection,
                    repository=repository,
                    matcher=matcher,
                    alert_manager=alert_manager,
                )
            else:
                process_pcap(
                    pcap_file=args.pcap,
                    output_packet=output_packet,
                    output_application=output_application,
                    output_flow=output_flow,
                    output_detection=output_detection,
                    repository=repository,
                    matcher=matcher,
                    alert_manager=alert_manager,
                )
    finally:
        if alert_manager is not None:
            alert_manager.close()




if __name__ == "__main__": 
    main()
