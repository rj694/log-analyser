"""Tests for detection modules."""

import pytest
from datetime import datetime, timedelta

from analyzer.models import AuthEvent, EventType, Severity
from analyzer.detectors import (
    BruteForceDetector,
    CompromiseDetector,
    PrivilegeEscalationDetector,
    UserEnumerationDetector,
)


def make_event(
    event_type: EventType,
    timestamp: datetime = None,
    username: str = "admin",
    source_ip: str = "192.0.2.100",
) -> AuthEvent:
    """Helper to create test events."""
    if timestamp is None:
        timestamp = datetime(2026, 1, 15, 10, 0, 0)
    return AuthEvent(
        timestamp=timestamp,
        hostname="server",
        service="sshd",
        pid=12345,
        event_type=event_type,
        username=username,
        source_ip=source_ip,
        raw_line="test line",
    )


class TestBruteForceDetector:
    """Tests for brute force detection."""

    def test_alert_at_exact_threshold(self) -> None:
        """Alert fires when exactly at threshold."""
        detector = BruteForceDetector(threshold=5, window_minutes=10)
        base_time = datetime(2026, 1, 15, 10, 0, 0)

        # Send exactly 5 failures
        for i in range(5):
            event = make_event(
                EventType.FAILED_LOGIN,
                timestamp=base_time + timedelta(seconds=i * 10),
            )
            alerts = detector.process_event(event)

        # Should alert on the 5th event
        assert len(alerts) == 1
        assert alerts[0].severity == Severity.HIGH
        assert alerts[0].rule_name == "Brute Force Attack"
        assert "T1110" in alerts[0].mitre_attack_id

    def test_no_alert_below_threshold(self) -> None:
        """No alert when below threshold."""
        detector = BruteForceDetector(threshold=5, window_minutes=10)
        base_time = datetime(2026, 1, 15, 10, 0, 0)

        # Send only 4 failures
        all_alerts = []
        for i in range(4):
            event = make_event(
                EventType.FAILED_LOGIN,
                timestamp=base_time + timedelta(seconds=i * 10),
            )
            all_alerts.extend(detector.process_event(event))

        assert len(all_alerts) == 0

    def test_time_window_respected(self) -> None:
        """Failures outside time window don't count."""
        detector = BruteForceDetector(threshold=5, window_minutes=10)

        # 3 failures at T=0
        t0 = datetime(2026, 1, 15, 10, 0, 0)
        for i in range(3):
            event = make_event(
                EventType.FAILED_LOGIN,
                timestamp=t0 + timedelta(seconds=i),
            )
            detector.process_event(event)

        # 3 more failures at T=15 minutes (outside 10-minute window)
        t1 = t0 + timedelta(minutes=15)
        all_alerts = []
        for i in range(3):
            event = make_event(
                EventType.FAILED_LOGIN,
                timestamp=t1 + timedelta(seconds=i),
            )
            all_alerts.extend(detector.process_event(event))

        # Should not alert - only 3 failures in current window
        assert len(all_alerts) == 0

    def test_different_ips_tracked_separately(self) -> None:
        """Each IP is tracked independently."""
        detector = BruteForceDetector(threshold=5, window_minutes=10)
        base_time = datetime(2026, 1, 15, 10, 0, 0)

        # 3 failures from IP 1
        for i in range(3):
            event = make_event(
                EventType.FAILED_LOGIN,
                timestamp=base_time + timedelta(seconds=i),
                source_ip="192.0.2.1",
            )
            detector.process_event(event)

        # 3 failures from IP 2
        all_alerts = []
        for i in range(3):
            event = make_event(
                EventType.FAILED_LOGIN,
                timestamp=base_time + timedelta(seconds=i),
                source_ip="192.0.2.2",
            )
            all_alerts.extend(detector.process_event(event))

        # Neither should alert (both have only 3)
        assert len(all_alerts) == 0

    def test_no_duplicate_alerts_per_ip(self) -> None:
        """Only one alert per IP per session."""
        detector = BruteForceDetector(threshold=5, window_minutes=10)
        base_time = datetime(2026, 1, 15, 10, 0, 0)

        # Send 10 failures
        alert_count = 0
        for i in range(10):
            event = make_event(
                EventType.FAILED_LOGIN,
                timestamp=base_time + timedelta(seconds=i * 10),
            )
            alerts = detector.process_event(event)
            alert_count += len(alerts)

        # Should only alert once
        assert alert_count == 1

    def test_invalid_user_counts_as_failure(self) -> None:
        """INVALID_USER events count towards brute force."""
        detector = BruteForceDetector(threshold=5, window_minutes=10)
        base_time = datetime(2026, 1, 15, 10, 0, 0)

        # Mix of FAILED_LOGIN and INVALID_USER
        all_alerts = []
        for i in range(5):
            event_type = (
                EventType.INVALID_USER if i % 2 == 0 else EventType.FAILED_LOGIN
            )
            event = make_event(
                event_type,
                timestamp=base_time + timedelta(seconds=i * 10),
            )
            all_alerts.extend(detector.process_event(event))

        assert len(all_alerts) == 1


class TestCompromiseDetector:
    """Tests for credential compromise detection."""

    def test_success_after_failures_detected(self) -> None:
        """Alert on successful login after multiple failures."""
        detector = CompromiseDetector(threshold=3)
        base_time = datetime(2026, 1, 15, 10, 0, 0)

        # 3 failures
        for i in range(3):
            event = make_event(
                EventType.FAILED_LOGIN,
                timestamp=base_time + timedelta(seconds=i),
            )
            detector.process_event(event)

        # Then success
        success_event = make_event(
            EventType.SUCCESSFUL_LOGIN,
            timestamp=base_time + timedelta(seconds=10),
        )
        alerts = detector.process_event(success_event)

        assert len(alerts) == 1
        assert alerts[0].severity == Severity.CRITICAL
        assert alerts[0].rule_name == "Credential Compromise"

    def test_no_alert_below_failure_threshold(self) -> None:
        """No alert if failures below threshold."""
        detector = CompromiseDetector(threshold=3)
        base_time = datetime(2026, 1, 15, 10, 0, 0)

        # Only 2 failures
        for i in range(2):
            event = make_event(
                EventType.FAILED_LOGIN,
                timestamp=base_time + timedelta(seconds=i),
            )
            detector.process_event(event)

        # Then success
        success_event = make_event(
            EventType.SUCCESSFUL_LOGIN,
            timestamp=base_time + timedelta(seconds=10),
        )
        alerts = detector.process_event(success_event)

        # No alert - only 2 failures
        assert len(alerts) == 0

    def test_different_users_tracked_separately(self) -> None:
        """(IP, username) pairs tracked independently."""
        detector = CompromiseDetector(threshold=3)
        base_time = datetime(2026, 1, 15, 10, 0, 0)

        # 3 failures for user1
        for i in range(3):
            event = make_event(
                EventType.FAILED_LOGIN,
                timestamp=base_time + timedelta(seconds=i),
                username="user1",
            )
            detector.process_event(event)

        # Success for user2 (different user)
        success_event = make_event(
            EventType.SUCCESSFUL_LOGIN,
            timestamp=base_time + timedelta(seconds=10),
            username="user2",
        )
        alerts = detector.process_event(success_event)

        # No alert - user2 had no failures
        assert len(alerts) == 0


class TestPrivilegeEscalationDetector:
    """Tests for privilege escalation detection."""

    def test_sudo_failed_detected(self) -> None:
        """Alert on failed sudo (NOT in sudoers)."""
        detector = PrivilegeEscalationDetector()

        event = make_event(EventType.SUDO_FAILED, username="baduser")
        alerts = detector.process_event(event)

        assert len(alerts) == 1
        assert alerts[0].severity == Severity.HIGH
        assert "sudo" in alerts[0].rule_name.lower()
        assert "T1548" in alerts[0].mitre_attack_id

    def test_su_failed_detected(self) -> None:
        """Alert on failed su authentication."""
        detector = PrivilegeEscalationDetector()

        event = make_event(EventType.SU_FAILED, username="baduser")
        alerts = detector.process_event(event)

        assert len(alerts) == 1
        assert alerts[0].severity == Severity.MEDIUM
        assert "su" in alerts[0].rule_name.lower()

    def test_successful_sudo_not_alerted(self) -> None:
        """No alert on successful sudo (normal admin activity)."""
        detector = PrivilegeEscalationDetector()

        event = make_event(EventType.SUDO, username="admin")
        alerts = detector.process_event(event)

        assert len(alerts) == 0


class TestUserEnumerationDetector:
    """Tests for user enumeration detection."""

    def test_enumeration_detected_at_threshold(self) -> None:
        """Alert when unique username count reaches threshold."""
        detector = UserEnumerationDetector(threshold=3)
        base_time = datetime(2026, 1, 15, 10, 0, 0)

        usernames = ["admin", "root", "test"]
        all_alerts = []
        for i, username in enumerate(usernames):
            event = make_event(
                EventType.FAILED_LOGIN,
                timestamp=base_time + timedelta(seconds=i),
                username=username,
            )
            all_alerts.extend(detector.process_event(event))

        assert len(all_alerts) == 1
        assert all_alerts[0].severity == Severity.MEDIUM
        assert "T1087" in all_alerts[0].mitre_attack_id

    def test_no_alert_below_threshold(self) -> None:
        """No alert when unique usernames below threshold."""
        detector = UserEnumerationDetector(threshold=3)
        base_time = datetime(2026, 1, 15, 10, 0, 0)

        usernames = ["admin", "root"]  # Only 2
        all_alerts = []
        for i, username in enumerate(usernames):
            event = make_event(
                EventType.FAILED_LOGIN,
                timestamp=base_time + timedelta(seconds=i),
                username=username,
            )
            all_alerts.extend(detector.process_event(event))

        assert len(all_alerts) == 0

    def test_same_username_multiple_times_counts_once(self) -> None:
        """Repeated username only counted once."""
        detector = UserEnumerationDetector(threshold=3)
        base_time = datetime(2026, 1, 15, 10, 0, 0)

        # Same username 5 times
        all_alerts = []
        for i in range(5):
            event = make_event(
                EventType.FAILED_LOGIN,
                timestamp=base_time + timedelta(seconds=i),
                username="admin",
            )
            all_alerts.extend(detector.process_event(event))

        # Only 1 unique username, no alert
        assert len(all_alerts) == 0

    def test_different_ips_tracked_separately(self) -> None:
        """Each IP tracked independently for enumeration."""
        detector = UserEnumerationDetector(threshold=3)
        base_time = datetime(2026, 1, 15, 10, 0, 0)

        # 2 usernames from IP 1
        for username in ["admin", "root"]:
            event = make_event(
                EventType.FAILED_LOGIN,
                timestamp=base_time,
                username=username,
                source_ip="192.0.2.1",
            )
            detector.process_event(event)

        # 2 usernames from IP 2
        all_alerts = []
        for username in ["test", "guest"]:
            event = make_event(
                EventType.FAILED_LOGIN,
                timestamp=base_time,
                username=username,
                source_ip="192.0.2.2",
            )
            all_alerts.extend(detector.process_event(event))

        # Neither IP has 3 unique usernames
        assert len(all_alerts) == 0
