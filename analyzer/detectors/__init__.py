"""Detection modules for identifying suspicious authentication patterns."""

from .base import BaseDetector, DetectorPipeline
from .brute_force import BruteForceDetector
from .compromise import CompromiseDetector
from .enumeration import UserEnumerationDetector
from .privilege import PrivilegeEscalationDetector

__all__ = [
    "BaseDetector",
    "BruteForceDetector",
    "CompromiseDetector",
    "DetectorPipeline",
    "PrivilegeEscalationDetector",
    "UserEnumerationDetector",
]
