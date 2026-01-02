"""Parser for Linux auth.log files."""

import re
from datetime import datetime
from pathlib import Path
from typing import Iterator, Optional

from ..models import AuthEvent, EventType
from .base import BaseParser


# =============================================================================
# Regex Patterns for auth.log Parsing
# =============================================================================

# Main log line pattern for Debian/Ubuntu auth.log format
# Example: "Jan 15 14:23:17 server sshd[12345]: Failed password for admin..."
AUTH_LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"  # timestamp
    r"(?P<hostname>\S+)\s+"  # hostname
    r"(?P<service>\w+)\[(?P<pid>\d+)\]:\s+"  # service[pid]:
    r"(?P<message>.*)$"  # message
)

# Event-specific patterns applied to the message portion
# Using named groups for clarity and maintainability

FAILED_PASSWORD = re.compile(
    r"Failed password for (?:invalid user )?(?P<username>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)

ACCEPTED_PASSWORD = re.compile(
    r"Accepted (?:password|publickey) for (?P<username>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)

# Matches: "admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/bash"
SUDO_COMMAND = re.compile(
    r"(?P<username>\S+)\s+:\s+TTY=\S+\s+;\s+PWD=\S+\s+;\s+"
    r"USER=(?P<target_user>\S+)\s+;\s+COMMAND=(?P<command>.+)$"
)

# Matches: "admin : user NOT in sudoers"
NOT_IN_SUDOERS = re.compile(r"(?P<username>\S+)\s+:\s+user NOT in sudoers")

# Matches: "pam_unix(su:auth): authentication failure; ... user=bob"
# Note: Use space before 'user=' to avoid matching 'ruser='
SU_AUTH_FAILURE = re.compile(
    r"pam_unix\(su(?::\w+)?\):\s+authentication failure.* user=(?P<username>\S+)"
)

# Matches successful su session opening
# Example: "pam_unix(su:session): session opened for user root by admin"
SU_SESSION_OPENED = re.compile(
    r"pam_unix\(su(?::\w+)?\):\s+session opened for user (?P<target_user>\S+)"
    r"(?: by (?P<username>\S+))?"
)

# Matches "invalid user" attempts (username enumeration indicator)
INVALID_USER = re.compile(r"Invalid user (?P<username>\S+) from (?P<ip>\S+)")


class AuthLogParser(BaseParser):
    """
    Parser for Linux auth.log files (Debian/Ubuntu format).

    Handles various authentication events including:
    - SSH login attempts (failed and successful)
    - sudo command execution and failures
    - su authentication attempts
    - Invalid user attempts (potential enumeration)

    The parser is tolerant of malformed lines, returning None for
    lines that cannot be parsed rather than raising exceptions.
    """

    def __init__(self, year: Optional[int] = None) -> None:
        """
        Initialise the auth.log parser.

        Args:
            year: The year to use for timestamps (auth.log doesn't include year).
                  Defaults to current year if not specified.
        """
        self._year = year if year is not None else datetime.now().year

    def parse_line(self, line: str) -> Optional[AuthEvent]:
        """
        Parse a single auth.log line into an AuthEvent.

        Args:
            line: A single line from auth.log.

        Returns:
            An AuthEvent if the line could be parsed, None otherwise.
        """
        # Try to match the main log line structure
        main_match = AUTH_LOG_PATTERN.match(line)
        if not main_match:
            return None

        # Extract base fields
        timestamp_str = main_match.group("timestamp")
        hostname = main_match.group("hostname")
        service = main_match.group("service")
        pid_str = main_match.group("pid")
        message = main_match.group("message")

        # Parse timestamp
        try:
            timestamp = self._parse_timestamp(timestamp_str)
        except ValueError:
            return None

        # Parse PID
        try:
            pid = int(pid_str)
        except ValueError:
            return None

        # Determine event type and extract event-specific fields
        event_type, username, source_ip = self._classify_event(service, message)

        return AuthEvent(
            timestamp=timestamp,
            hostname=hostname,
            service=service,
            pid=pid,
            event_type=event_type,
            username=username,
            source_ip=source_ip,
            raw_line=line,
        )

    def _parse_timestamp(self, timestamp_str: str) -> datetime:
        """
        Parse auth.log timestamp and add year.

        auth.log format: "Jan 15 14:23:17" (no year)

        Args:
            timestamp_str: Timestamp string from auth.log.

        Returns:
            datetime object with the configured year.

        Raises:
            ValueError: If the timestamp cannot be parsed.
        """
        # Parse without year first
        dt = datetime.strptime(timestamp_str, "%b %d %H:%M:%S")
        # Add the configured year
        return dt.replace(year=self._year)

    def _classify_event(
        self, service: str, message: str
    ) -> tuple[EventType, Optional[str], Optional[str]]:
        """
        Classify the event type and extract relevant fields from the message.

        Args:
            service: The service name (sshd, sudo, su, etc.).
            message: The log message portion.

        Returns:
            Tuple of (event_type, username, source_ip).
        """
        username: Optional[str] = None
        source_ip: Optional[str] = None

        # Check for failed password (SSH)
        match = FAILED_PASSWORD.search(message)
        if match:
            username = match.group("username")
            source_ip = match.group("ip")
            return EventType.FAILED_LOGIN, username, source_ip

        # Check for accepted password/publickey (SSH)
        match = ACCEPTED_PASSWORD.search(message)
        if match:
            username = match.group("username")
            source_ip = match.group("ip")
            return EventType.SUCCESSFUL_LOGIN, username, source_ip

        # Check for "NOT in sudoers" (failed privilege escalation)
        match = NOT_IN_SUDOERS.search(message)
        if match:
            username = match.group("username")
            return EventType.SUDO_FAILED, username, None

        # Check for successful sudo command
        match = SUDO_COMMAND.search(message)
        if match:
            username = match.group("username")
            return EventType.SUDO, username, None

        # Check for su authentication failure
        match = SU_AUTH_FAILURE.search(message)
        if match:
            username = match.group("username")
            return EventType.SU_FAILED, username, None

        # Check for successful su session
        match = SU_SESSION_OPENED.search(message)
        if match:
            username = match.group("username")
            return EventType.SU, username, None

        # Check for invalid user attempts
        match = INVALID_USER.search(message)
        if match:
            username = match.group("username")
            source_ip = match.group("ip")
            return EventType.INVALID_USER, username, source_ip

        # Default to OTHER for unrecognised messages
        return EventType.OTHER, None, None


# =============================================================================
# Convenience Functions
# =============================================================================


def parse_line(line: str, year: Optional[int] = None) -> Optional[AuthEvent]:
    """
    Parse a single auth.log line.

    Convenience function that creates a parser and parses one line.

    Args:
        line: A single line from auth.log.
        year: The year to use for timestamps (defaults to current year).

    Returns:
        An AuthEvent if the line could be parsed, None otherwise.
    """
    parser = AuthLogParser(year=year)
    return parser.parse_line(line)


def parse_file(path: Path, year: Optional[int] = None) -> Iterator[AuthEvent]:
    """
    Parse all lines in an auth.log file.

    Convenience function that creates a parser and iterates through the file.

    Args:
        path: Path to the auth.log file.
        year: The year to use for timestamps (defaults to current year).

    Yields:
        AuthEvent objects for each successfully parsed line.
    """
    parser = AuthLogParser(year=year)
    yield from parser.parse_file(path)
