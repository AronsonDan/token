from datetime import datetime, timezone
from rules.base import BaseRule, Finding
from models.user_info import UserInfo


class UnusedUserRule(BaseRule):
    """Check if user account has never been used."""

    @property
    def rule_name(self) -> str:
        return "USER_NEVER_LOGGED_IN"

    @property
    def severity(self) -> str:
        return "medium"

    async def check(self, iam_client, user: UserInfo) -> Finding | None:
        """Check if user has never logged in."""
        if user.password_last_used is None:
            # Calculate account age
            create_date = datetime.fromisoformat(user.create_date.replace('Z', '+00:00'))
            days_since_creation = (datetime.now(timezone.utc) - create_date).days

            return Finding(
                rule_name=self.rule_name,
                severity=self.severity,
                user_name=user.user_name,
                description=f"User {user.user_name} created {days_since_creation} days ago but has never logged in",
                metadata={
                    'days_since_creation': days_since_creation,
                    'created_date': user.create_date
                }
            )

        return None