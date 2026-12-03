# Quick start

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

# Check which identity you are about to use
aws sts get-caller-identity --profile my-audit-profile

# Audit every function in a region
python3 main.py --profile my-audit-profile --region us-east-1

# Audit one function
python3 main.py --profile my-audit-profile --region us-east-1 --function my-function
```

Or use the setup script: `./run_audit.sh --profile my-audit-profile --region us-east-1`

Reports appear in `findings/`. Permissions and all options are listed in [README.md](README.md).

## Moving from `config/credentials.json`

Older versions required access keys in a JSON file. Delete the keys from that file, create a profile (`aws configure sso` or `aws configure --profile audit`) and pass `--profile`. If those keys were ever shared or committed, rotate them.
