"""Brute force attack detection module."""

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List, Set

from ..models import (
    Alert,
    AuthEvent,
    EventType,
    Severity,
    BRUTE_FORCE_THRESHOLD,
    BRUTE_FORCE_WINDOW_MINUTES,
)
from .base import BaseDetector


class BruteForceDetector(BaseDetector):
    """
    Detects brute force login attempts by monitoring failed login frequency.

    Security Rationale:
    Brute force attacks attempt to guess credentials by rapidly trying
    many passwords. This detector identifies such attacks by tracking
    failed login attempts from each source IP within a sliding time window.

    Detection Logic:
    - Tracks failed logins (FAILED_LOGIN, INVALID_USER) by source IP
    - Uses a sliding time window to cluster attempts
    - Alerts when failures from a single IP exceed the threshold
    - Only alerts once per IP per analysis session to avoid alert fatigue

    MITRE ATT&CK: T1110 - Brute Force
    """

    def __init__(
        self,
        threshold: int = BRUTE_FORCE_THRESHOLD,
        window_minutes: int = BRUTE_FORCE_WINDOW_MINUTES,
    ) -> None:
        """
        Initialise the brute force detector.

        Args:
            threshold: Number of failed attempts before alerting.
            window_minutes: Time window in minutes for clustering attempts.
        """
        self._threshold = threshold
        self._window = timedelta(minutes=window_minutes)

        # Track failure timestamps by source IP
        # Dict[source_ip, List[timestamp]]
        self._failures: Dict[str, List[datetime]] = defaultdict(list)

        # Track IPs we've already alerted on to avoid duplicates
        self._alerted_ips: Set[str] = set()

        # Store all alerts generated
        self._alerts: List[Alert] = []

    def process_event(self, event: AuthEvent) -> List[Alert]:
        """
        Process an authentication event for brute force patterns.

        Only processes FAILED_LOGIN and INVALID_USER events with
        a source IP. Maintains a sliding window of failures per IP
        and alerts when the threshold is exceeded.

        Args:
            event: The authentication event to process.

        Returns:
            List containing an alert if threshold exceeded, else empty.
        """
        # Only process failed login attempts with source IP
        if event.event_type not in (EventType.FAILED_LOGIN, EventType.INVALID_USER):
            return []

        if event.source_ip is None:
            return []

        source_ip = event.source_ip

        # Add this failure to the tracking list
        self._failures[source_ip].append(event.timestamp)

        # Prune old failures outside the time window
        cutoff = event.timestamp - self._window
        self._failures[source_ip] = [
            ts for ts in self._failures[source_ip] if ts > cutoff
        ]

        # Check if threshold exceeded and we haven't already alerted
        failure_count = len(self._failures[source_ip])
        if failure_count >= self._threshold and source_ip not in self._alerted_ips:
            self._alerted_ips.add(source_ip)
            alert = self._create_alert(source_ip, failure_count, event)
            self._alerts.append(alert)
            return [alert]

        return []

    def _create_alert(
        self, source_ip: str, failure_count: int, triggering_event: AuthEvent
    ) -> Alert:
        """
        Create a brute force alert.

        Args:
            source_ip: The attacking source IP.
            failure_count: Number of failures detected.
            triggering_event: The event that triggered the alert.

        Returns:
            A populated Alert object.
        """
        return Alert(
            timestamp=triggering_event.timestamp,
            severity=Severity.HIGH,
            rule_name="Brute Force Attack",
            description=(
                f"Detected {failure_count} failed login attempts from {source_ip} "
                f"within {int(self._window.total_seconds() / 60)} minutes. "
                f"This pattern is consistent with an automated password guessing attack."
            ),
            source_ip=source_ip,
            username=triggering_event.username,
            evidence=[triggering_event.raw_line],
            mitre_attack_id="T1110",
        )

    def get_alerts(self) -> List[Alert]:
        """Get all brute force alerts generated."""
        return list(self._alerts)

    def reset(self) -> None:
        """Reset detector state for reuse."""
        self._failures.clear()
        self._alerted_ips.clear()
        self._alerts.clear()
