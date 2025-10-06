from datetime import datetime, timezone
from rules.base import BaseRule, Finding
from models.user_info import UserInfo


class PasswordAgeRule(BaseRule):
    """Check if user password has been used recently."""

    def __init__(self, max_days_inactive: int = 90):
        self.max_days_inactive = max_days_inactive

    @property
    def rule_name(self) -> str:
        return "PASSWORD_NOT_USED_RECENTLY"

    @property
    def severity(self) -> str:
        return "medium"

    async def check(self, iam_client, user: UserInfo) -> Finding | None:
        """Check if password has been used recently."""
        if not user.password_last_used:
            return None

        try:
            last_used = datetime.fromisoformat(user.password_last_used.replace('Z', '+00:00'))
            days_since_use = (datetime.now(timezone.utc) - last_used).days

            if days_since_use > self.max_days_inactive:
                return Finding(
                    rule_name=self.rule_name,
                    severity=self.severity,
                    user_name=user.user_name,
                    description=f"User {user.user_name} password not used in {days_since_use} days",
                    metadata={
                        'days_since_last_use': days_since_use,
                        'threshold_days': self.max_days_inactive,
                        'last_used': user.password_last_used
                    }
                )

            return None

        except Exception as e:
            return None