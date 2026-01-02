"""Tests for auth.log parsing functionality."""

import pytest
from datetime import datetime

from analyzer.models import EventType
from analyzer.parsers.auth_log import AuthLogParser, parse_line


class TestAuthLogParser:
    """Tests for AuthLogParser."""

    @pytest.fixture
    def parser(self) -> AuthLogParser:
        """Create a parser with fixed year for deterministic tests."""
        return AuthLogParser(year=2026)

    # =========================================================================
    # Valid log line tests - all event types
    # =========================================================================

    def test_parse_failed_password(self, parser: AuthLogParser) -> None:
        """Parse failed password attempt."""
        line = (
            "Jan 15 10:00:00 server sshd[12345]: "
            "Failed password for admin from 192.0.2.100 port 52341 ssh2"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.event_type == EventType.FAILED_LOGIN
        assert event.username == "admin"
        assert event.source_ip == "192.0.2.100"
        assert event.service == "sshd"
        assert event.pid == 12345
        assert event.hostname == "server"

    def test_parse_failed_password_invalid_user(self, parser: AuthLogParser) -> None:
        """Parse failed password for invalid user (username enumeration)."""
        line = (
            "Jan 15 10:00:00 server sshd[12345]: "
            "Failed password for invalid user test from 192.0.2.100 port 52341 ssh2"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.event_type == EventType.FAILED_LOGIN
        assert event.username == "test"
        assert event.source_ip == "192.0.2.100"

    def test_parse_accepted_password(self, parser: AuthLogParser) -> None:
        """Parse successful password authentication."""
        line = (
            "Jan 15 10:00:00 server sshd[12345]: "
            "Accepted password for admin from 192.0.2.100 port 52341 ssh2"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.event_type == EventType.SUCCESSFUL_LOGIN
        assert event.username == "admin"
        assert event.source_ip == "192.0.2.100"

    def test_parse_accepted_publickey(self, parser: AuthLogParser) -> None:
        """Parse successful publickey authentication."""
        line = (
            "Jan 15 10:00:00 server sshd[12345]: "
            "Accepted publickey for deploy from 192.0.2.100 port 52341 ssh2"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.event_type == EventType.SUCCESSFUL_LOGIN
        assert event.username == "deploy"

    def test_parse_sudo_command(self, parser: AuthLogParser) -> None:
        """Parse successful sudo command execution."""
        line = (
            "Jan 15 10:00:00 server sudo[12345]: "
            "admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/bash"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.event_type == EventType.SUDO
        assert event.username == "admin"

    def test_parse_sudo_not_in_sudoers(self, parser: AuthLogParser) -> None:
        """Parse failed sudo (user not in sudoers)."""
        line = (
            "Jan 15 10:00:00 server sudo[12345]: "
            "jsmith : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/jsmith ; "
            "USER=root ; COMMAND=/bin/bash"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.event_type == EventType.SUDO_FAILED
        assert event.username == "jsmith"

    def test_parse_su_auth_failure(self, parser: AuthLogParser) -> None:
        """Parse failed su authentication."""
        line = (
            "Jan 15 10:00:00 server su[12345]: "
            "pam_unix(su:auth): authentication failure; logname=bob uid=1000 "
            "euid=0 tty=/dev/pts/0 ruser=bob rhost= user=root"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.event_type == EventType.SU_FAILED
        assert event.username == "root"

    def test_parse_invalid_user(self, parser: AuthLogParser) -> None:
        """Parse invalid user attempt."""
        line = (
            "Jan 15 10:00:00 server sshd[12345]: "
            "Invalid user test from 192.0.2.100 port 52341"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.event_type == EventType.INVALID_USER
        assert event.username == "test"
        assert event.source_ip == "192.0.2.100"

    def test_parse_timestamp(self, parser: AuthLogParser) -> None:
        """Verify timestamp parsing with configured year."""
        line = (
            "Mar  5 14:23:17 server sshd[12345]: "
            "Accepted password for admin from 192.0.2.100 port 52341 ssh2"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.timestamp == datetime(2026, 3, 5, 14, 23, 17)

    # =========================================================================
    # Malformed line tests - should return None, not crash
    # =========================================================================

    def test_malformed_empty_line(self, parser: AuthLogParser) -> None:
        """Empty line returns None."""
        assert parser.parse_line("") is None

    def test_malformed_no_timestamp(self, parser: AuthLogParser) -> None:
        """Line without timestamp returns None."""
        line = "server sshd[12345]: Failed password for admin"
        assert parser.parse_line(line) is None

    def test_malformed_no_pid(self, parser: AuthLogParser) -> None:
        """Line without PID returns None."""
        line = "Jan 15 10:00:00 server sshd: Failed password for admin"
        assert parser.parse_line(line) is None

    def test_malformed_invalid_pid(self, parser: AuthLogParser) -> None:
        """Line with non-numeric PID returns None."""
        line = "Jan 15 10:00:00 server sshd[abc]: Failed password for admin"
        assert parser.parse_line(line) is None

    def test_malformed_garbage(self, parser: AuthLogParser) -> None:
        """Random garbage returns None."""
        assert parser.parse_line("not a valid log line at all") is None
        assert parser.parse_line("12345") is None
        assert parser.parse_line("   ") is None

    def test_malformed_invalid_timestamp(self, parser: AuthLogParser) -> None:
        """Invalid timestamp format returns None."""
        line = "NotAMonth 99 99:99:99 server sshd[12345]: message"
        assert parser.parse_line(line) is None

    # =========================================================================
    # Edge cases
    # =========================================================================

    def test_ipv6_address(self, parser: AuthLogParser) -> None:
        """Parse log line with IPv6 address."""
        line = (
            "Jan 15 10:00:00 server sshd[12345]: "
            "Failed password for admin from 2001:db8::1 port 52341 ssh2"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.source_ip == "2001:db8::1"
        assert event.event_type == EventType.FAILED_LOGIN

    def test_username_with_dots(self, parser: AuthLogParser) -> None:
        """Parse username containing dots."""
        line = (
            "Jan 15 10:00:00 server sshd[12345]: "
            "Failed password for john.doe from 192.0.2.100 port 52341 ssh2"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.username == "john.doe"

    def test_username_with_numbers(self, parser: AuthLogParser) -> None:
        """Parse username containing numbers."""
        line = (
            "Jan 15 10:00:00 server sshd[12345]: "
            "Failed password for user123 from 192.0.2.100 port 52341 ssh2"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.username == "user123"

    def test_single_digit_day(self, parser: AuthLogParser) -> None:
        """Parse timestamp with single-digit day (padded with space)."""
        line = (
            "Jan  5 10:00:00 server sshd[12345]: "
            "Accepted password for admin from 192.0.2.100 port 52341 ssh2"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.timestamp.day == 5

    def test_unrecognised_message_returns_other(self, parser: AuthLogParser) -> None:
        """Unrecognised message type returns OTHER event."""
        line = "Jan 15 10:00:00 server sshd[12345]: Some other message"
        event = parser.parse_line(line)

        assert event is not None
        assert event.event_type == EventType.OTHER
        assert event.username is None
        assert event.source_ip is None


class TestParseLineConvenience:
    """Tests for the parse_line convenience function."""

    def test_parse_line_function(self) -> None:
        """Convenience function works correctly."""
        line = (
            "Jan 15 10:00:00 server sshd[12345]: "
            "Failed password for admin from 192.0.2.100 port 52341 ssh2"
        )
        event = parse_line(line, year=2026)

        assert event is not None
        assert event.username == "admin"

    def test_parse_line_defaults_to_current_year(self) -> None:
        """parse_line uses current year by default."""
        line = (
            "Jan 15 10:00:00 server sshd[12345]: "
            "Failed password for admin from 192.0.2.100 port 52341 ssh2"
        )
        event = parse_line(line)

        assert event is not None
        assert event.timestamp.year == datetime.now().year
