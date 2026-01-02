"""Log analyser for detecting suspicious authentication patterns."""

from .models import (
    Alert,
    AuthEvent,
    EventType,
    Severity,
    BRUTE_FORCE_THRESHOLD,
    BRUTE_FORCE_WINDOW_MINUTES,
    SUCCESS_AFTER_FAILURE_THRESHOLD,
    USER_ENUM_THRESHOLD,
)

__version__ = "0.1.0"

__all__ = [
    "Alert",
    "AuthEvent",
    "EventType",
    "Severity",
    "BRUTE_FORCE_THRESHOLD",
    "BRUTE_FORCE_WINDOW_MINUTES",
    "SUCCESS_AFTER_FAILURE_THRESHOLD",
    "USER_ENUM_THRESHOLD",
]
