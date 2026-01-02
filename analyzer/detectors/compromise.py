"""Credential compromise detection module."""

from collections import defaultdict
from typing import Dict, List, Set, Tuple

from ..models import (
    Alert,
    AuthEvent,
    EventType,
    Severity,
    SUCCESS_AFTER_FAILURE_THRESHOLD,
)
from .base import BaseDetector


class CompromiseDetector(BaseDetector):
    """
    Detects potential credential compromise by correlating failures with success.

    Security Rationale:
    A successful login following multiple failed attempts from the same
    source suggests the attacker has guessed or obtained valid credentials.
    This is a critical finding as it indicates active account compromise.

    Detection Logic:
    - Tracks failed login attempts by (source_ip, username) pairs
    - When a successful login occurs, checks for prior failures
    - Alerts if failures exceed threshold (distinguishes from typos)
    - Higher severity than pure brute force as it indicates success

    MITRE ATT&CK: T1110 - Brute Force (successful credential compromise)
    """

    def __init__(self, threshold: int = SUCCESS_AFTER_FAILURE_THRESHOLD) -> None:
        """
        Initialise the compromise detector.

        Args:
            threshold: Number of prior failures before flagging a success
                       as suspicious. Default of 3 filters out typos.
        """
        self._threshold = threshold

        # Track failure counts by (source_ip, username) tuple
        # Dict[(ip, user), count]
        self._failures: Dict[Tuple[str, str], int] = defaultdict(int)

        # Track pairs we've already alerted on
        self._alerted_pairs: Set[Tuple[str, str]] = set()

        # Store evidence lines for alerts
        # Dict[(ip, user), List[raw_line]]
        self._evidence: Dict[Tuple[str, str], List[str]] = defaultdict(list)

        # Store all alerts generated
        self._alerts: List[Alert] = []

    def process_event(self, event: AuthEvent) -> List[Alert]:
        """
        Process an authentication event for compromise patterns.

        Tracks failed logins by (IP, username) pairs. When a successful
        login occurs, checks if prior failures exceed the threshold,
        indicating potential credential compromise.

        Args:
            event: The authentication event to process.

        Returns:
            List containing an alert if compromise detected, else empty.
        """
        # Need both source IP and username for correlation
        if event.source_ip is None or event.username is None:
            return []

        key = (event.source_ip, event.username)

        # Track failed logins
        if event.event_type in (EventType.FAILED_LOGIN, EventType.INVALID_USER):
            self._failures[key] += 1
            self._evidence[key].append(event.raw_line)
            return []

        # Check for success after failures
        if event.event_type == EventType.SUCCESSFUL_LOGIN:
            prior_failures = self._failures.get(key, 0)

            if prior_failures >= self._threshold and key not in self._alerted_pairs:
                self._alerted_pairs.add(key)
                # Add the successful login to evidence
                evidence = list(self._evidence.get(key, []))
                evidence.append(event.raw_line)

                alert = self._create_alert(
                    source_ip=event.source_ip,
                    username=event.username,
                    failure_count=prior_failures,
                    success_event=event,
                    evidence=evidence,
                )
                self._alerts.append(alert)
                return [alert]

        return []

    def _create_alert(
        self,
        source_ip: str,
        username: str,
        failure_count: int,
        success_event: AuthEvent,
        evidence: List[str],
    ) -> Alert:
        """
        Create a credential compromise alert.

        Args:
            source_ip: The source IP of the attacker.
            username: The compromised username.
            failure_count: Number of failures before success.
            success_event: The successful login event.
            evidence: List of relevant log lines.

        Returns:
            A populated Alert object with CRITICAL severity.
        """
        return Alert(
            timestamp=success_event.timestamp,
            severity=Severity.CRITICAL,
            rule_name="Credential Compromise",
            description=(
                f"Successful login for user '{username}' from {source_ip} "
                f"after {failure_count} failed attempts. "
                f"This pattern strongly suggests credential compromise - "
                f"the attacker has likely guessed or obtained valid credentials. "
                f"Immediate investigation and password reset recommended."
            ),
            source_ip=source_ip,
            username=username,
            evidence=evidence,
            mitre_attack_id="T1110",
        )

    def get_alerts(self) -> List[Alert]:
        """Get all compromise alerts generated."""
        return list(self._alerts)

    def reset(self) -> None:
        """Reset detector state for reuse."""
        self._failures.clear()
        self._alerted_pairs.clear()
        self._evidence.clear()
        self._alerts.clear()
