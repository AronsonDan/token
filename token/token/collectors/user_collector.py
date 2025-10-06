import asyncio
from models.user_info import UserInfo


class UserCollector:
    """Collects IAM user data from AWS."""

    def __init__(self, iam_client):
        self.iam_client = iam_client

    async def fetch_all_users(self) -> list[UserInfo]:
        """Fetch all IAM users with basic details."""
        users_data = []
        paginator = self.iam_client.get_paginator('list_users')

        async for page in paginator.paginate():
            user_tasks = [self._get_user_basic_info(user) for user in page['Users']]
            page_users = await asyncio.gather(*user_tasks)
            users_data.extend(page_users)

        return users_data

    async def _get_user_basic_info(self, user: dict) -> UserInfo:
        """Get basic info for a specific IAM user."""
        return UserInfo.from_user(user, mfa_enabled=False)