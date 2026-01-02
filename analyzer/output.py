"""Output formatting and export functions."""

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .models import Alert, Severity


# Severity to colour mapping for rich output
SEVERITY_COLOURS = {
    Severity.INFORMATIONAL: "dim",
    Severity.LOW: "blue",
    Severity.MEDIUM: "yellow",
    Severity.HIGH: "red",
    Severity.CRITICAL: "bold red on white",
}

# Severity display names
SEVERITY_NAMES = {
    Severity.INFORMATIONAL: "INFO",
    Severity.LOW: "LOW",
    Severity.MEDIUM: "MEDIUM",
    Severity.HIGH: "HIGH",
    Severity.CRITICAL: "CRITICAL",
}


def print_alerts(
    alerts: List[Alert], verbose: bool = False, console: Optional[Console] = None
) -> None:
    """
    Print alerts to the terminal with severity-based formatting.

    Args:
        alerts: List of alerts to display.
        verbose: Whether to show detailed evidence.
        console: Optional Rich console (creates one if not provided).
    """
    if console is None:
        console = Console()

    if not alerts:
        console.print("[green]No security alerts detected.[/green]")
        return

    # Sort alerts by severity (highest first) then by timestamp
    sorted_alerts = sorted(
        alerts,
        key=lambda a: (-a.severity.value, a.timestamp),
    )

    console.print()
    console.print(f"[bold]Found {len(alerts)} security alert(s):[/bold]")
    console.print()

    for alert in sorted_alerts:
        _print_alert(alert, verbose, console)


def _print_alert(alert: Alert, verbose: bool, console: Console) -> None:
    """
    Print a single alert with formatting.

    Args:
        alert: The alert to display.
        verbose: Whether to show detailed evidence.
        console: Rich console for output.
    """
    severity_name = SEVERITY_NAMES[alert.severity]
    severity_colour = SEVERITY_COLOURS[alert.severity]

    # Create header with severity badge
    severity_badge = Text(f" {severity_name} ", style=severity_colour)

    # Build alert content
    content_lines = [
        f"[bold]{alert.rule_name}[/bold]",
        "",
        alert.description,
        "",
        f"[dim]Time:[/dim] {alert.timestamp.strftime('%Y-%m-%d %H:%M:%S')}",
    ]

    if alert.source_ip:
        content_lines.append(f"[dim]Source IP:[/dim] {alert.source_ip}")

    if alert.username:
        content_lines.append(f"[dim]Username:[/dim] {alert.username}")

    if alert.mitre_attack_id:
        content_lines.append(f"[dim]MITRE ATT&CK:[/dim] {alert.mitre_attack_id}")

    if verbose and alert.evidence:
        content_lines.append("")
        content_lines.append("[dim]Evidence:[/dim]")
        for line in alert.evidence[:5]:  # Limit to 5 lines
            # Truncate long lines
            display_line = line[:100] + "..." if len(line) > 100 else line
            content_lines.append(f"  [dim]{display_line}[/dim]")
        if len(alert.evidence) > 5:
            content_lines.append(f"  [dim]... and {len(alert.evidence) - 5} more[/dim]")

    content = "\n".join(content_lines)

    # Create panel with border colour based on severity
    border_style = "red" if alert.severity.value >= Severity.HIGH.value else "yellow"

    panel = Panel(
        content,
        title=severity_badge,
        title_align="left",
        border_style=border_style,
    )

    console.print(panel)


def print_summary(
    total_events: int,
    alerts: List[Alert],
    console: Optional[Console] = None,
) -> None:
    """
    Print analysis summary statistics.

    Args:
        total_events: Total number of events processed.
        alerts: List of alerts generated.
        console: Optional Rich console.
    """
    if console is None:
        console = Console()

    # Count alerts by severity
    severity_counts: Dict[Severity, int] = {}
    for alert in alerts:
        severity_counts[alert.severity] = severity_counts.get(alert.severity, 0) + 1

    # Create summary table
    table = Table(title="Analysis Summary", show_header=False)
    table.add_column("Metric", style="bold")
    table.add_column("Value", justify="right")

    table.add_row("Events processed", str(total_events))
    table.add_row("Total alerts", str(len(alerts)))

    for severity in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]:
        count = severity_counts.get(severity, 0)
        if count > 0:
            style = SEVERITY_COLOURS[severity]
            table.add_row(
                f"  {SEVERITY_NAMES[severity]}",
                Text(str(count), style=style),
            )

    console.print()
    console.print(table)


def alert_to_dict(alert: Alert) -> Dict[str, Any]:
    """
    Convert an Alert to a JSON-serialisable dictionary.

    Args:
        alert: The alert to convert.

    Returns:
        Dictionary representation of the alert.
    """
    return {
        "timestamp": alert.timestamp.isoformat(),
        "severity": alert.severity.name,
        "severity_level": alert.severity.value,
        "rule_name": alert.rule_name,
        "description": alert.description,
        "source_ip": alert.source_ip,
        "username": alert.username,
        "evidence": alert.evidence,
        "mitre_attack_id": alert.mitre_attack_id,
    }


def export_json(
    alerts: List[Alert],
    output_path: Path,
    total_events: int = 0,
) -> None:
    """
    Export alerts to a JSON file.

    Args:
        alerts: List of alerts to export.
        output_path: Path to write the JSON file.
        total_events: Total number of events processed.
    """
    # Build report structure
    report = {
        "generated_at": datetime.now().isoformat(),
        "summary": {
            "total_events": total_events,
            "total_alerts": len(alerts),
            "critical": sum(1 for a in alerts if a.severity == Severity.CRITICAL),
            "high": sum(1 for a in alerts if a.severity == Severity.HIGH),
            "medium": sum(1 for a in alerts if a.severity == Severity.MEDIUM),
            "low": sum(1 for a in alerts if a.severity == Severity.LOW),
        },
        "alerts": [alert_to_dict(a) for a in alerts],
    }

    with output_path.open("w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
