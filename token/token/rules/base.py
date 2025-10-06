from abc import ABC, abstractmethod
from dataclasses import dataclass
from models.user_info import UserInfo


@dataclass
class Finding:
    """Represents a security finding for a user."""
    rule_name: str
    severity: str  # "critical", "high", "medium", "low", "info"
    user_name: str
    description: str
    metadata: dict = None

    def to_dict(self):
        """Convert finding to dictionary."""
        result = {
            'rule_name': self.rule_name,
            'severity': self.severity,
            'user_name': self.user_name,
            'description': self.description,
        }
        if self.metadata:
            result['metadata'] = self.metadata
        return result


class BaseRule(ABC):
    """Abstract base class for identity security rules."""

    @property
    @abstractmethod
    def rule_name(self) -> str:
        """Return the name of the rule."""
        pass

    @property
    @abstractmethod
    def severity(self) -> str:
        """Return the severity level of findings from this rule."""
        pass

    @abstractmethod
    async def check(self, iam_client, user: UserInfo) -> Finding | None:
        """
        Check the rule against a user.

        Returns:
            Finding if an issue is found, None otherwise
        """
        pass