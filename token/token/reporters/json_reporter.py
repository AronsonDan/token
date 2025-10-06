import json
from models.user_info import UserInfo
from rules.base import Finding


class JSONReporter:
    """Reports analysis results in JSON format."""

    def save_users(self, users: list[UserInfo], filename: str = 'iam_users.json'):
        """Save user data to JSON file."""
        users_dict = [user.to_dict() for user in users]
        with open(filename, 'w') as f:
            json.dump(users_dict, f, indent=2)
        print(f"Saved {len(users)} users to {filename}")

    def save_findings(self, findings: list[Finding], filename: str = 'findings.json'):
        """Save security findings to JSON file grouped by user."""
        # Group findings by user
        grouped_findings = self._group_by_user(findings)

        summary = {
            'total_findings': len(findings),
            'total_users_with_findings': len(grouped_findings),
            'by_severity': self._count_by_severity(findings),
            'by_rule': self._count_by_rule(findings),
            'findings_by_user': grouped_findings
        }

        with open(filename, 'w') as f:
            json.dump(summary, f, indent=2)

        print(f"Saved {len(findings)} findings for {len(grouped_findings)} users to {filename}")
        self._print_summary(findings)

    def _group_by_user(self, findings: list[Finding]) -> dict:
        """Group findings by user name."""
        grouped = {}
        for finding in findings:
            user_name = finding.user_name
            if user_name not in grouped:
                grouped[user_name] = {
                    'user_name': user_name,
                    'total_findings': 0,
                    'findings': []
                }
            grouped[user_name]['total_findings'] += 1
            grouped[user_name]['findings'].append(finding.to_dict())

        # Convert to list and sort by total findings (descending)
        return sorted(grouped.values(), key=lambda x: x['total_findings'], reverse=True)

    def _count_by_severity(self, findings: list[Finding]) -> dict:
        """Count findings by severity level."""
        counts = {}
        for finding in findings:
            severity = finding.severity
            counts[severity] = counts.get(severity, 0) + 1
        return counts

    def _count_by_rule(self, findings: list[Finding]) -> dict:
        """Count findings by rule name."""
        counts = {}
        for finding in findings:
            rule_name = finding.rule_name
            counts[rule_name] = counts.get(rule_name, 0) + 1
        return counts

    def _print_summary(self, findings: list[Finding]):
        """Print a summary of findings to console."""
        if not findings:
            print("No security issues found!")
            return

        print("\nSecurity Findings Summary:")
        print("-" * 50)

        by_severity = self._count_by_severity(findings)
        for severity in ['critical', 'high', 'medium', 'low', 'info']:
            if severity in by_severity:
                print(f"  {severity.upper()}: {by_severity[severity]}")

        print("\nFindings by Rule:")
        print("-" * 50)
        by_rule = self._count_by_rule(findings)
        for rule_name, count in sorted(by_rule.items(), key=lambda x: x[1], reverse=True):
            print(f"  {rule_name}: {count}")