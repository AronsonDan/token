from dataclasses import dataclass


@dataclass
class UserInfo:
    user_name: str
    user_id: str
    arn: str
    create_date: str
    path: str
    mfa_enabled: bool
    password_last_used: str | None = None

    @classmethod
    def from_user(cls, user: dict, **kwargs):
        """Create UserInfo from AWS IAM user dict."""
        return cls(
            user_name=user["UserName"],
            user_id=user["UserId"],
            arn=user["Arn"],
            create_date=user["CreateDate"].isoformat(),
            path=user.get("Path", "/"),
            password_last_used=user["PasswordLastUsed"].isoformat()
            if "PasswordLastUsed" in user
            else None,
            **kwargs,
        )

    def to_dict(self):
        """Convert UserInfo to dictionary."""
        result = {
            "UserName": self.user_name,
            "UserId": self.user_id,
            "Arn": self.arn,
            "CreateDate": self.create_date,
            "Path": self.path,
            "MFAEnabled": self.mfa_enabled,
        }
        if self.password_last_used:
            result["PasswordLastUsed"] = self.password_last_used
        return result
