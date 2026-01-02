"""Abstract base class for log file parsers."""

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Iterator, Optional

from ..models import AuthEvent


class BaseParser(ABC):
    """
    Abstract base class defining the interface for log file parsers.

    Subclasses must implement parse_line() to handle their specific
    log format. The parse_file() method provides common file iteration
    logic.
    """

    @abstractmethod
    def parse_line(self, line: str) -> Optional[AuthEvent]:
        """
        Parse a single log line into an AuthEvent.

        Args:
            line: A single line from the log file.

        Returns:
            An AuthEvent if the line could be parsed, None otherwise.
            Returning None for unparseable lines allows graceful handling
            of malformed entries without crashing.
        """
        pass

    def parse_file(self, path: Path) -> Iterator[AuthEvent]:
        """
        Parse all lines in a log file, yielding AuthEvents.

        Args:
            path: Path to the log file to parse.

        Yields:
            AuthEvent objects for each successfully parsed line.
            Lines that cannot be parsed are silently skipped.

        Raises:
            FileNotFoundError: If the log file does not exist.
            PermissionError: If the log file cannot be read.
        """
        with path.open("r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.rstrip("\n\r")
                if not line:
                    continue
                event = self.parse_line(line)
                if event is not None:
                    yield event
