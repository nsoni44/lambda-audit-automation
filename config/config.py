"""
Configuration handler for Lambda Security Audit Automation

AWS authentication uses the standard AWS credential chain (environment
variables, shared profiles, SSO, instance or container roles). A config file is
optional and only needed for audit settings.
"""
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict

logger = logging.getLogger(__name__)

EXAMPLE_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"

DEFAULT_AUDIT = {
    "scan_for_secrets": True,
    "static_analysis": True,
    "check_iam_permissions": True,
    "check_public_access": True,
    "include_dependencies": False,
}

DEFAULT_TOOLS = {
    "trufflehog_entropy_threshold": 3.0,
    "max_file_size_mb": 10,
    "timeout_seconds": 300,
}


class ConfigError(Exception):
    """Configuration error"""


class ConfigManager:
    """Loads optional settings from a JSON file"""

    def __init__(self, config_path: str = None):
        """
        Args:
            config_path: Path to a JSON config file. If omitted,
                         config/audit.json (or the legacy config/credentials.json)
                         is used when present, otherwise defaults apply.
        """
        if config_path is not None and not os.path.exists(config_path):
            raise ConfigError(f"Configuration file not found: {config_path}")

        if config_path is None:
            here = Path(__file__).parent
            for name in ("audit.json", "credentials.json"):
                if (here / name).exists():
                    config_path = str(here / name)
                    break

        self.config_path = config_path
        self.config: Dict[str, Any] = {}
        if config_path:
            self._load_config()

    def _load_config(self):
        try:
            with open(self.config_path, "r", encoding="utf-8") as f:
                self.config = json.load(f)
        except json.JSONDecodeError as e:
            raise ConfigError(f"Invalid JSON in config file: {e}")
        except OSError as e:
            raise ConfigError(f"Error reading config file: {e}")
        self._validate_config()

    def _validate_config(self):
        aws = self.config.get("aws", {})
        key = aws.get("access_key_id")
        secret = aws.get("secret_access_key")
        if not key and not secret:
            return
        if not (key and secret):
            raise ConfigError("Set both access_key_id and secret_access_key, or neither")
        if key == EXAMPLE_ACCESS_KEY:
            raise ConfigError("The config file contains AWS example credentials; remove them")
        logger.warning(
            "Static AWS keys in a config file are deprecated and risky. "
            "Remove them and use --profile, SSO or --role-arn instead."
        )

    def get_aws_config(self) -> Dict[str, str]:
        return self.config.get("aws", {})

    def get_audit_config(self) -> Dict[str, bool]:
        return {**DEFAULT_AUDIT, **self.config.get("audit", {})}

    def get_tool_config(self) -> Dict[str, Any]:
        return {**DEFAULT_TOOLS, **self.config.get("tools", {})}

    def get_config(self) -> Dict[str, Any]:
        return self.config
