"""Entry point for running the analyser as a module."""

import sys
from typing import List

from rich.console import Console

from .cli import parse_args
from .detectors import (
    BruteForceDetector,
    CompromiseDetector,
    DetectorPipeline,
    PrivilegeEscalationDetector,
    UserEnumerationDetector,
)
from .models import Alert
from .output import export_json, print_alerts, print_summary
from .parsers import parse_file


def main() -> int:
    """
    Main entry point for the log analyser.

    Parses command-line arguments, processes the log file through
    all detectors, and outputs results.

    Returns:
        Exit code (0 for success, 1 for errors).
    """
    console = Console()

    try:
        config = parse_args()
    except SystemExit:
        return 1

    # Display header
    console.print()
    console.print("[bold]Log Analyser[/bold]")
    console.print(f"Analysing: {config.logfile}")
    console.print()

    # Create detectors with configured thresholds
    detectors = [
        BruteForceDetector(
            threshold=config.failed_threshold,
            window_minutes=config.time_window,
        ),
        CompromiseDetector(),
        PrivilegeEscalationDetector(),
        UserEnumerationDetector(),
    ]
    pipeline = DetectorPipeline(detectors)

    # Process log file
    total_events = 0
    all_alerts: List[Alert] = []

    try:
        for event in parse_file(config.logfile):
            total_events += 1
            alerts = pipeline.process_event(event)
            all_alerts.extend(alerts)

            if config.verbose and total_events % 1000 == 0:
                console.print(f"[dim]Processed {total_events} events...[/dim]")

    except FileNotFoundError:
        console.print(f"[red]Error: File not found: {config.logfile}[/red]")
        return 1
    except PermissionError:
        console.print(f"[red]Error: Permission denied: {config.logfile}[/red]")
        return 1
    except UnicodeDecodeError as e:
        console.print(f"[red]Error: Unable to decode file: {e}[/red]")
        return 1

    # Output results
    print_alerts(all_alerts, verbose=config.verbose, console=console)
    print_summary(total_events, all_alerts, console=console)

    # Export JSON if requested
    if config.output:
        try:
            export_json(all_alerts, config.output, total_events)
            console.print()
            console.print(f"[green]Report exported to: {config.output}[/green]")
        except PermissionError:
            console.print(f"[red]Error: Cannot write to {config.output}[/red]")
            return 1
        except OSError as e:
            console.print(f"[red]Error writing report: {e}[/red]")
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
