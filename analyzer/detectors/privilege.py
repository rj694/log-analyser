"""Privilege escalation detection module."""

from typing import List

from ..models import Alert, AuthEvent, EventType, Severity
from .base import BaseDetector


class PrivilegeEscalationDetector(BaseDetector):
    """
    Detects failed privilege escalation attempts.

    Security Rationale:
    Failed sudo or su attempts indicate a user trying to gain elevated
    privileges they don't have. "NOT in sudoers" events are particularly
    significant as they indicate someone attempting to use sudo without
    authorisation.

    Detection Logic:
    - Alerts on SUDO_FAILED events (e.g., "NOT in sudoers")
    - Alerts on SU_FAILED events (failed su authentication)
    - Does NOT alert on successful sudo (normal admin activity)
    - Each failed attempt generates an alert for investigation

    MITRE ATT&CK: T1548 - Abuse Elevation Control Mechanism
    """

    def __init__(self) -> None:
        """Initialise the privilege escalation detector."""
        self._alerts: List[Alert] = []

    def process_event(self, event: AuthEvent) -> List[Alert]:
        """
        Process an authentication event for privilege escalation attempts.

        Only alerts on failed privilege escalation (SUDO_FAILED, SU_FAILED).
        Successful sudo/su is considered normal admin activity.

        Args:
            event: The authentication event to process.

        Returns:
            List containing an alert if failed escalation detected.
        """
        if event.event_type == EventType.SUDO_FAILED:
            alert = self._create_sudo_failed_alert(event)
            self._alerts.append(alert)
            return [alert]

        if event.event_type == EventType.SU_FAILED:
            alert = self._create_su_failed_alert(event)
            self._alerts.append(alert)
            return [alert]

        return []

    def _create_sudo_failed_alert(self, event: AuthEvent) -> Alert:
        """
        Create an alert for failed sudo attempt.

        "NOT in sudoers" events are particularly significant as they
        indicate unauthorised privilege escalation attempts.

        Args:
            event: The SUDO_FAILED event.

        Returns:
            A populated Alert object.
        """
        return Alert(
            timestamp=event.timestamp,
            severity=Severity.HIGH,
            rule_name="Failed Privilege Escalation (sudo)",
            description=(
                f"User '{event.username}' attempted to use sudo but is not "
                f"authorised. This could indicate a compromised account attempting "
                f"to escalate privileges, or an insider threat. "
                f"Verify this user should not have sudo access."
            ),
            source_ip=event.source_ip,
            username=event.username,
            evidence=[event.raw_line],
            mitre_attack_id="T1548",
        )

    def _create_su_failed_alert(self, event: AuthEvent) -> Alert:
        """
        Create an alert for failed su attempt.

        Failed su attempts may indicate credential guessing for
        privilege escalation.

        Args:
            event: The SU_FAILED event.

        Returns:
            A populated Alert object.
        """
        return Alert(
            timestamp=event.timestamp,
            severity=Severity.MEDIUM,
            rule_name="Failed Privilege Escalation (su)",
            description=(
                f"Failed su authentication attempt for user '{event.username}'. "
                f"This could indicate an attempt to switch to another user "
                f"account without proper credentials."
            ),
            source_ip=event.source_ip,
            username=event.username,
            evidence=[event.raw_line],
            mitre_attack_id="T1548",
        )

    def get_alerts(self) -> List[Alert]:
        """Get all privilege escalation alerts generated."""
        return list(self._alerts)

    def reset(self) -> None:
        """Reset detector state for reuse."""
        self._alerts.clear()
