"""Command-line interface for the log analyser."""

import argparse
from pathlib import Path
from typing import List, Optional

from .models import BRUTE_FORCE_THRESHOLD, BRUTE_FORCE_WINDOW_MINUTES


def create_parser() -> argparse.ArgumentParser:
    """
    Create and configure the argument parser.

    Returns:
        Configured ArgumentParser instance.
    """
    parser = argparse.ArgumentParser(
        prog="analyzer",
        description=(
            "Analyse Linux auth.log files for suspicious authentication patterns. "
            "Detects brute force attacks, credential compromise, and privilege "
            "escalation attempts."
        ),
        epilog=(
            "Examples:\n"
            "  python -m analyzer /var/log/auth.log\n"
            "  python -m analyzer auth.log --failed-threshold 10\n"
            "  python -m analyzer auth.log -o report.json\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "logfile",
        type=Path,
        help="Path to the auth.log file to analyse",
    )

    parser.add_argument(
        "--failed-threshold",
        type=int,
        default=BRUTE_FORCE_THRESHOLD,
        metavar="N",
        help=(
            f"Number of failed attempts before brute force alert "
            f"(default: {BRUTE_FORCE_THRESHOLD})"
        ),
    )

    parser.add_argument(
        "--time-window",
        type=int,
        default=BRUTE_FORCE_WINDOW_MINUTES,
        metavar="MINUTES",
        help=(
            f"Time window in minutes for clustering failed attempts "
            f"(default: {BRUTE_FORCE_WINDOW_MINUTES})"
        ),
    )

    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        metavar="PATH",
        help="Output file for JSON report",
    )

    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show detailed output including all parsed events",
    )

    return parser


class Config:
    """
    Configuration container for the analyser.

    Holds validated configuration from command-line arguments.
    """

    def __init__(
        self,
        logfile: Path,
        failed_threshold: int,
        time_window: int,
        output: Optional[Path],
        verbose: bool,
    ) -> None:
        """
        Initialise configuration.

        Args:
            logfile: Path to the log file to analyse.
            failed_threshold: Failed attempts before brute force alert.
            time_window: Time window in minutes for clustering.
            output: Optional path for JSON report output.
            verbose: Whether to show detailed output.
        """
        self.logfile = logfile
        self.failed_threshold = failed_threshold
        self.time_window = time_window
        self.output = output
        self.verbose = verbose


def parse_args(args: Optional[List[str]] = None) -> Config:
    """
    Parse command-line arguments and return configuration.

    Args:
        args: Optional list of arguments (defaults to sys.argv).

    Returns:
        Validated Config object.

    Raises:
        SystemExit: If arguments are invalid.
    """
    parser = create_parser()
    namespace = parser.parse_args(args)

    # Validate logfile exists
    if not namespace.logfile.exists():
        parser.error(f"Log file not found: {namespace.logfile}")

    if not namespace.logfile.is_file():
        parser.error(f"Not a file: {namespace.logfile}")

    # Validate thresholds are positive
    if namespace.failed_threshold < 1:
        parser.error("Failed threshold must be at least 1")

    if namespace.time_window < 1:
        parser.error("Time window must be at least 1 minute")

    return Config(
        logfile=namespace.logfile,
        failed_threshold=namespace.failed_threshold,
        time_window=namespace.time_window,
        output=namespace.output,
        verbose=namespace.verbose,
    )
