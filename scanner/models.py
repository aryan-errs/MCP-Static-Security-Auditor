from dataclasses import dataclass
from enum import Enum


_SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    # str already provides all comparison methods, so @total_ordering won't
    # override them. Define all four explicitly to get rank-based ordering.
    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return _SEVERITY_RANK[self.value] < _SEVERITY_RANK[other.value]

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return _SEVERITY_RANK[self.value] <= _SEVERITY_RANK[other.value]

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return _SEVERITY_RANK[self.value] > _SEVERITY_RANK[other.value]

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return _SEVERITY_RANK[self.value] >= _SEVERITY_RANK[other.value]


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    tool_name: str
    location: str  # JSON path within the tool definition
    message: str
    evidence: str
    remediation: str
