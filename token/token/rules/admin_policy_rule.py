from rules.base import BaseRule, Finding
from models.user_info import UserInfo


class AdminPolicyRule(BaseRule):
    """Check if users have administrator policies directly attached."""

    @property
    def rule_name(self) -> str:
        return "USER_HAS_ADMIN_POLICY"

    @property
    def severity(self) -> str:
        return "critical"

    async def check(self, iam_client, user: UserInfo) -> Finding | None:
        """Check if user has admin policies attached."""
        admin_policies = []

        try:
            # Get attached managed policies
            response = await iam_client.list_attached_user_policies(UserName=user.user_name)
            attached_policies = response.get('AttachedPolicies', [])

            for policy in attached_policies:
                policy_name = policy['PolicyName'].lower()
                policy_arn = policy['PolicyArn']

                # Check for admin-related policies
                if self._is_admin_policy(policy_name, policy_arn):
                    admin_policies.append({
                        'policy_name': policy['PolicyName'],
                        'policy_arn': policy_arn,
                        'type': 'managed'
                    })

            # Get inline policies
            inline_response = await iam_client.list_user_policies(UserName=user.user_name)
            inline_policy_names = inline_response.get('PolicyNames', [])

            # Check each inline policy for admin permissions
            for policy_name in inline_policy_names:
                policy_doc_response = await iam_client.get_user_policy(
                    UserName=user.user_name,
                    PolicyName=policy_name
                )

                policy_document = policy_doc_response.get('PolicyDocument', {})
                if self._has_admin_permissions(policy_document):
                    admin_policies.append({
                        'policy_name': policy_name,
                        'type': 'inline',
                        'has_full_access': True
                    })

            if admin_policies:
                return Finding(
                    rule_name=self.rule_name,
                    severity=self.severity,
                    user_name=user.user_name,
                    description=f"User {user.user_name} has {len(admin_policies)} administrator policy/policies directly attached",
                    metadata={
                        'admin_policies': admin_policies,
                        'total_count': len(admin_policies)
                    }
                )

            return None

        except Exception as e:
            return None

    def _is_admin_policy(self, policy_name: str, policy_arn: str) -> bool:
        """Check if policy is an admin policy based on name or ARN."""
        admin_keywords = [
            'administrator',
            'admin',
            'poweruser',
            'fullaccess',
            'root'
        ]

        # Check well-known AWS admin policy ARN
        if policy_arn == 'arn:aws:iam::aws:policy/AdministratorAccess':
            return True

        # Check policy name for admin keywords
        policy_name_lower = policy_name.lower()
        return any(keyword in policy_name_lower for keyword in admin_keywords)

    def _has_admin_permissions(self, policy_document: dict) -> bool:
        """Check if inline policy has admin-level permissions."""
        if not policy_document or 'Statement' not in policy_document:
            return False

        statements = policy_document.get('Statement', [])
        if not isinstance(statements, list):
            statements = [statements]

        for statement in statements:
            effect = statement.get('Effect', '')
            action = statement.get('Action', [])
            resource = statement.get('Resource', [])

            # Check for Allow effect with wildcard actions on all resources
            if effect == 'Allow':
                if isinstance(action, str):
                    action = [action]
                if isinstance(resource, str):
                    resource = [resource]

                # Check for full admin access pattern: Action: "*", Resource: "*"
                if '*' in action and '*' in resource:
                    return True

        return False
