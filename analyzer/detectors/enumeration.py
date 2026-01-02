"""User enumeration detection module."""

from collections import defaultdict
from typing import Dict, List, Set

from ..models import (
    Alert,
    AuthEvent,
    EventType,
    Severity,
    USER_ENUM_THRESHOLD,
)
from .base import BaseDetector


class UserEnumerationDetector(BaseDetector):
    """
    Detects username enumeration attempts.

    Security Rationale:
    Attackers often probe systems to discover valid usernames before
    attempting password attacks. This detector identifies when a single
    source IP attempts to authenticate as multiple different usernames,
    which is abnormal behaviour for legitimate users.

    Detection Logic:
    - Tracks unique usernames attempted from each source IP
    - Alerts when unique usernames exceed threshold (default 3)
    - Only counts failed attempts (successful logins aren't enumeration)
    - One alert per source IP to avoid alert fatigue

    MITRE ATT&CK: T1087 - Account Discovery
    """

    def __init__(self, threshold: int = USER_ENUM_THRESHOLD) -> None:
        """
        Initialise the user enumeration detector.

        Args:
            threshold: Number of unique usernames before alerting.
        """
        self._threshold = threshold

        # Track unique usernames per source IP
        # Dict[source_ip, Set[username]]
        self._usernames_by_ip: Dict[str, Set[str]] = defaultdict(set)

        # Track IPs we've already alerted on
        self._alerted_ips: Set[str] = set()

        # Store all alerts generated
        self._alerts: List[Alert] = []

    def process_event(self, event: AuthEvent) -> List[Alert]:
        """
        Process an authentication event for enumeration patterns.

        Tracks unique usernames attempted from each source IP.
        Only considers failed attempts as enumeration indicators.

        Args:
            event: The authentication event to process.

        Returns:
            List containing an alert if enumeration detected.
        """
        # Only process failed login attempts with both IP and username
        if event.event_type not in (EventType.FAILED_LOGIN, EventType.INVALID_USER):
            return []

        if event.source_ip is None or event.username is None:
            return []

        source_ip = event.source_ip
        username = event.username

        # Track this username for this IP
        self._usernames_by_ip[source_ip].add(username)

        # Check if threshold exceeded
        unique_count = len(self._usernames_by_ip[source_ip])
        if unique_count >= self._threshold and source_ip not in self._alerted_ips:
            self._alerted_ips.add(source_ip)
            alert = self._create_alert(
                source_ip=source_ip,
                usernames=self._usernames_by_ip[source_ip],
                triggering_event=event,
            )
            self._alerts.append(alert)
            return [alert]

        return []

    def _create_alert(
        self,
        source_ip: str,
        usernames: Set[str],
        triggering_event: AuthEvent,
    ) -> Alert:
        """
        Create a user enumeration alert.

        Args:
            source_ip: The source IP performing enumeration.
            usernames: Set of usernames attempted.
            triggering_event: The event that triggered the alert.

        Returns:
            A populated Alert object.
        """
        username_list = ", ".join(sorted(usernames)[:5])
        if len(usernames) > 5:
            username_list += f", ... ({len(usernames)} total)"

        return Alert(
            timestamp=triggering_event.timestamp,
            severity=Severity.MEDIUM,
            rule_name="User Enumeration Attempt",
            description=(
                f"Source {source_ip} attempted login as {len(usernames)} different "
                f"usernames: {username_list}. "
                f"This pattern suggests username enumeration to discover valid accounts."
            ),
            source_ip=source_ip,
            username=None,  # Multiple usernames involved
            evidence=[triggering_event.raw_line],
            mitre_attack_id="T1087",
        )

    def get_alerts(self) -> List[Alert]:
        """Get all enumeration alerts generated."""
        return list(self._alerts)

    def reset(self) -> None:
        """Reset detector state for reuse."""
        self._usernames_by_ip.clear()
        self._alerted_ips.clear()
        self._alerts.clear()
