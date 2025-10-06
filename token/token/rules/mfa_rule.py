from rules.base import BaseRule, Finding
from models.user_info import UserInfo


class MFARule(BaseRule):
    """Check if users have MFA enabled."""

    @property
    def rule_name(self) -> str:
        return "MFA_NOT_ENABLED"

    @property
    def severity(self) -> str:
        return "high"

    async def check(self, iam_client, user: UserInfo) -> Finding | None:
        """Check if user has MFA enabled."""
        try:
            response = await iam_client.list_mfa_devices(UserName=user.user_name)
            mfa_devices = response.get('MFADevices', [])

            if len(mfa_devices) == 0:
                return Finding(
                    rule_name=self.rule_name,
                    severity=self.severity,
                    user_name=user.user_name,
                    description=f"User {user.user_name} does not have MFA enabled",
                    metadata={'mfa_device_count': 0}
                )

            # Update user info with MFA status
            user.mfa_enabled = True
            return None

        except Exception as e:
            return None