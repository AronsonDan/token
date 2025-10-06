import importlib
import inspect
from pathlib import Path
from rules.base import BaseRule


class RuleRegistry:
    """Automatically discovers and registers all rules in the rules directory."""

    def __init__(self):
        self._rules = []

    def discover_rules(self) -> list[BaseRule]:
        """
        Automatically discover and instantiate all rule classes in the rules directory.

        Returns:
            List of instantiated rule objects
        """
        rules_dir = Path(__file__).parent
        rule_files = rules_dir.glob("*_rule.py")

        for rule_file in rule_files:
            module_name = f"rules.{rule_file.stem}"

            try:
                # Import the module
                module = importlib.import_module(module_name)

                # Find all classes in the module that inherit from BaseRule
                for name, obj in inspect.getmembers(module, inspect.isclass):
                    if issubclass(obj, BaseRule) and obj is not BaseRule:
                        # Instantiate the rule
                        rule_instance = obj()
                        self._rules.append(rule_instance)
                        print(f"  ✓ Loaded rule: {rule_instance.rule_name}")

            except Exception as e:
                print(f"  ✗ Failed to load {rule_file.name}: {e}")

        return self._rules

    def get_rules(self) -> list[BaseRule]:
        """Get all registered rules."""
        return self._rules