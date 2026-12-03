import csv
import json
import os
import tempfile
import unittest
from unittest import mock

from config.config import ConfigError, ConfigManager
from main import parse_args
from modules.aws_client import AWSClient, AWSClientError
from modules.findings import FindingsManager
from modules.redact import redact
from modules.scanner import SecurityScanner

FAKE_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"  # built at runtime, not a real key


def write_config(directory, data):
    path = os.path.join(directory, "c.json")
    with open(path, "w") as f:
        json.dump(data, f)
    return path


class ConfigTests(unittest.TestCase):
    def test_config_without_keys_is_valid(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = ConfigManager(write_config(d, {"aws": {"profile": "audit"}}))
            self.assertEqual(cfg.get_aws_config()["profile"], "audit")
            self.assertTrue(cfg.get_audit_config()["scan_for_secrets"])

    def test_half_configured_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ConfigError):
                ConfigManager(write_config(d, {"aws": {"access_key_id": "x"}}))

    def test_missing_explicit_file_is_an_error(self):
        with self.assertRaises(ConfigError):
            ConfigManager("/nonexistent/config.json")


class ClientTests(unittest.TestCase):
    @mock.patch("modules.aws_client.boto3.Session")
    def test_profile_is_passed_to_session(self, session):
        session.return_value.region_name = "eu-west-1"
        AWSClient(profile="audit")
        self.assertEqual(session.call_args.kwargs["profile_name"], "audit")

    @mock.patch("modules.aws_client.boto3.Session")
    def test_role_is_assumed_with_external_id(self, session):
        sts = session.return_value.client.return_value
        sts.assume_role.return_value = {"Credentials": {
            "AccessKeyId": "a", "SecretAccessKey": "b", "SessionToken": "c"}}
        AWSClient(region="us-east-1", role_arn="arn:aws:iam::123456789012:role/x", external_id="id")
        self.assertEqual(sts.assume_role.call_args.kwargs["ExternalId"], "id")
        self.assertEqual(session.call_args.kwargs["aws_session_token"], "c")

    @mock.patch("modules.aws_client.boto3.Session")
    def test_missing_region_is_an_error(self, session):
        session.return_value.region_name = None
        with self.assertRaises(AWSClientError):
            AWSClient()

    @mock.patch("modules.aws_client.boto3.Session")
    def test_public_access_detection(self, session):
        client = AWSClient(region="us-east-1")
        cases = [("*", True), ({"AWS": "*"}, True), ({"AWS": ["*"]}, True),
                 ({"Service": "s3.amazonaws.com"}, False)]
        for principal, expected in cases:
            client.get_lambda_policy = lambda _n, p=principal: {
                "Statement": [{"Effect": "Allow", "Principal": p}]}
            self.assertEqual(client.check_public_access("f"), expected, principal)


class ReportSafetyTests(unittest.TestCase):
    def test_redact_hides_value_and_length(self):
        self.assertEqual(redact("abcdefghij"), "abcd********")
        self.assertEqual(redact("abcdefghij" * 5), "abcd********")

    def test_scanned_secret_never_reaches_findings(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as f:
                f.write(f'AWS_KEY = "{FAKE_KEY}"\n')
            findings = SecurityScanner().scan_code_directory(d)
            self.assertTrue(findings)
            self.assertNotIn(FAKE_KEY, json.dumps(findings))

    def test_html_is_escaped_and_csv_formula_neutralised(self):
        with tempfile.TemporaryDirectory() as d:
            manager = FindingsManager(d)
            manager.add_findings([{"type": "T", "severity": "HIGH",
                                   "message": "<script>alert(1)</script>"},
                                  {"type": "T", "severity": "LOW",
                                   "message": "=1+1"}], "test", "fn")
            with open(manager.export_html_report()) as f:
                self.assertNotIn("<script>alert(1)", f.read())
            with open(manager.save_csv_report()) as f:
                self.assertIn("'=1+1", [row["message"] for row in csv.DictReader(f)])


class CliTests(unittest.TestCase):
    def test_new_and_legacy_arguments(self):
        self.assertEqual(parse_args(["--profile", "p", "--function", "f"]).function, "f")
        legacy = parse_args(["c.json", "fn"])
        self.assertEqual((legacy.config_file, legacy.function_name), ("c.json", "fn"))


if __name__ == "__main__":
    unittest.main()
