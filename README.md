# Lambda Security Audit Automation

Read-only security audit for AWS Lambda functions. It checks every function in a region for exposed secrets, risky code patterns, over-permissive IAM roles and public access, and writes JSON, CSV and HTML reports.

## Sample findings (fictional data)

| Severity | Type | Example |
|---|---|---|
| CRITICAL | Secret in code | `handler.py` contains a hardcoded AWS key (shown masked) |
| CRITICAL | Environment variable | `DB_PASSWORD` stored in plain text |
| CRITICAL | Public access | Resource policy allows any principal |
| HIGH | IAM | Execution role allows `s3:*` on `*` |
| HIGH | Code pattern | Possible command injection via `os.system` |

Full HTML example: [docs/sample/sample-report.html](docs/sample/sample-report.html) (download and open in a browser).

## What it checks

| Area | Checks |
|---|---|
| Secrets | Hardcoded keys, passwords and tokens in function code and environment variables |
| Code | Patterns that suggest SQL or command injection, insecure deserialization, weak cryptography |
| IAM | Over-permissive execution roles, wildcard actions and resources |
| Exposure | Resource policies that allow any principal |

Findings are pattern-based. Review them before acting: expect some false positives, and do not treat a clean report as proof of security. Function URLs and policy conditions are not evaluated yet.

## Quick start

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

python3 main.py --profile my-audit-profile --region us-east-1
```

Requires Python 3.10 or newer.

## AWS authentication

The tool uses the standard AWS credential chain. **Do not put access keys in files.**

| Method | Command |
|---|---|
| Named profile or IAM Identity Center (SSO) | `python3 main.py --profile audit` |
| Environment variables | `AWS_PROFILE=audit AWS_REGION=eu-west-1 python3 main.py` |
| Assume a role (recommended for client accounts) | `python3 main.py --profile base --role-arn arn:aws:iam::123456789012:role/LambdaAudit --external-id YOUR-ID` |
| Instance or container role | `python3 main.py --region us-east-1` |

### Minimum IAM policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "lambda:ListFunctions",
        "lambda:GetFunction",
        "lambda:GetPolicy",
        "iam:GetRole",
        "iam:ListRolePolicies",
        "iam:GetRolePolicy",
        "iam:ListAttachedRolePolicies"
      ],
      "Resource": "*"
    }
  ]
}
```

No S3 permission is needed: function code is downloaded through the temporary URL returned by `lambda:GetFunction`. To assume a role, the caller also needs `sts:AssumeRole` on that role.

## Options

| Option | Meaning |
|---|---|
| `--function NAME` | Audit one function |
| `--profile`, `--region` | AWS profile and region |
| `--role-arn`, `--external-id` | Assume a role before auditing |
| `--config FILE` | Optional settings file, see `config/audit.json.example` |
| `--output-dir DIR` | Report directory (default `findings/`) |

## Reports

Each run writes `audit_findings_<time>.json`, `audit_findings_<time>.csv` and `audit_report_<time>.html`. Detected secrets are masked. Reports still describe your weaknesses, so keep them private.

## Fixing common findings

- **Hardcoded secret:** move it to AWS Secrets Manager or SSM Parameter Store, then rotate it.
- **Over-permissive role:** replace `s3:*` on `*` with the specific actions and ARNs the function needs.
- **Public function:** remove the wildcard principal, or put the function behind an authenticated API.

## Development

```bash
python3 -m unittest discover -s tests -v
```

## Authorized use only

Run this only against AWS accounts you own or have written permission to assess.

## License

MIT, see [LICENSE](LICENSE). Security reports: see [SECURITY.md](SECURITY.md).

Need a full cloud security audit? See [svetris.com](https://svetris.com).
