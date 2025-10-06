from datetime import datetime, timezone
from rules.base import BaseRule, Finding
from models.user_info import UserInfo


class AccessKeyAgeRule(BaseRule):
    """Check if user has old access keys that need rotation."""

    def __init__(self, max_days_old: int = 90):
        self.max_days_old = max_days_old

    @property
    def rule_name(self) -> str:
        return "ACCESS_KEY_TOO_OLD"

    @property
    def severity(self) -> str:
        return "high"

    async def check(self, iam_client, user: UserInfo) -> Finding | None:
        """Check if user has access keys older than threshold."""
        try:
            response = await iam_client.list_access_keys(UserName=user.user_name)
            access_keys = response.get('AccessKeyMetadata', [])

            if not access_keys:
                return None

            old_keys = []
            for key in access_keys:
                if key['Status'] != 'Active':
                    continue

                create_date = key['CreateDate']
                if create_date.tzinfo is None:
                    create_date = create_date.replace(tzinfo=timezone.utc)

                days_old = (datetime.now(timezone.utc) - create_date).days

                if days_old > self.max_days_old:
                    old_keys.append({
                        'access_key_id': key['AccessKeyId'],
                        'days_old': days_old,
                        'created_date': create_date.isoformat()
                    })

            if old_keys:
                return Finding(
                    rule_name=self.rule_name,
                    severity=self.severity,
                    user_name=user.user_name,
                    description=f"User {user.user_name} has {len(old_keys)} access key(s) older than {self.max_days_old} days",
                    metadata={
                        'old_keys': old_keys,
                        'threshold_days': self.max_days_old
                    }
                )

            return None

        except Exception as e:
            return None