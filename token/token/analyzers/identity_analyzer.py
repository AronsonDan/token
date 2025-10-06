import asyncio
from models.user_info import UserInfo
from rules.base import BaseRule, Finding


class IdentityAnalyzer:
    """Analyzes IAM users against security rules."""

    def __init__(self, rules: list[BaseRule]):
        self.rules = rules

    async def analyze_users(self, iam_client, users: list[UserInfo]) -> list[Finding]:
        """
        Run all rules against all users concurrently.

        Returns:
            List of findings from all rules
        """
        all_findings = []

        # Run all rules for all users concurrently
        tasks = []
        for user in users:
            for rule in self.rules:
                tasks.append(self._check_rule_for_user(rule, iam_client, user))

        results = await asyncio.gather(*tasks)

        # Filter out None results
        all_findings = [finding for finding in results if finding is not None]

        return all_findings

    async def _check_rule_for_user(self, rule: BaseRule, iam_client, user: UserInfo) -> Finding | None:
        """Check a single rule for a single user."""
        try:
            return await rule.check(iam_client, user)
        except Exception as e:
            # Log error but don't fail the entire analysis
            print(f"Error checking rule {rule.rule_name} for user {user.user_name}: {e}")
            return None