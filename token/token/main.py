import asyncio
import client
from collectors.user_collector import UserCollector
from analyzers.identity_analyzer import IdentityAnalyzer
from reporters.json_reporter import JSONReporter
from rules.registry import RuleRegistry


async def main():
    """Main function to analyze AWS IAM identity security."""
    # AWS credentials
    aws_access_key_id = 'YOUR_ACCESS_KEY_ID'
    aws_secret_access_key = 'YOUR_SECRET_ACCESS_KEY'
    region_name = 'us-east-1'

    # Initialize components
    async with client.get_async(aws_access_key_id, aws_secret_access_key, region_name) as iam_client:
        # 1. Collect users
        print("Collecting IAM users...")
        collector = UserCollector(iam_client)
        users = await collector.fetch_all_users()
        print(f"Found {len(users)} users")

        # 2. Auto-discover and load all rules
        print("\nDiscovering security rules...")
        registry = RuleRegistry()
        rules = registry.discover_rules()

        # 3. Analyze users against rules
        print(f"\nRunning {len(rules)} security rules...")
        analyzer = IdentityAnalyzer(rules)
        findings = await analyzer.analyze_users(iam_client, users)

        # 4. Report results
        reporter = JSONReporter()
        reporter.save_users(users, 'iam_users.json')
        reporter.save_findings(findings, 'findings.json')


if __name__ == "__main__":
    asyncio.run(main())
