# AWS Security Posture Auditor

A command-line tool that scans your AWS account for common security misconfigurations and maps each finding to the **Cyber Kill Chain** framework.

```
$ aws-auditor

 AWS Security Posture Audit Report
┌─────────────────────────────────────────────────────┐
│ Account ID:    123456789012                          │
│ Identity ARN:  arn:aws:iam::123456789012:user/audit  │
│ Scan Time:     2025-05-16 11:59:05 UTC               │
│ Duration:      55.3s                                 │
└─────────────────────────────────────────────────────┘

 CRITICAL (3)   HIGH (4)   MEDIUM (3)   LOW (2)   INFO (0)

Kill Chain Coverage
╭──────────────────────────┬───────┬───────────────────────╮
│ Kill Chain Phase         │ Total │ Breakdown by Severity │
├──────────────────────────┼───────┼───────────────────────┤
│ Initial Access           │   5   │ 3 CRIT  2 HIGH        │
│ Privilege Escalation     │   1   │ 1 CRIT                │
│ Defense Evasion          │   3   │ 2 HIGH  1 LOW         │
│ Credential Access        │   2   │ 1 MEDI  1 LOW         │
│ Impact                   │   1   │ 1 MEDI                │
╰──────────────────────────┴───────┴───────────────────────╯
```

## What It Checks

| Check ID | Service | Finding | Severity | Kill Chain Phase |
|----------|---------|---------|----------|-----------------|
| S3-001 | S3 | No/partial public access block | CRITICAL / HIGH | Initial Access |
| S3-002 | S3 | Public ACL grant | CRITICAL | Initial Access |
| S3-003 | S3 | Default encryption disabled | MEDIUM | Impact |
| S3-004 | S3 | Versioning disabled | LOW | Impact |
| S3-005 | S3 | Access logging disabled | LOW | Defense Evasion |
| IAM-001 | IAM | Root account MFA not enabled | CRITICAL | Initial Access |
| IAM-002 | IAM | Root account has active access keys | CRITICAL | Credential Access |
| IAM-003 | IAM | Weak / missing password policy | HIGH / MEDIUM | Credential Access |
| IAM-004 | IAM | Console user without MFA | HIGH | Initial Access |
| IAM-005 | IAM | Access key older than 90 days | MEDIUM | Credential Access |
| IAM-006 | IAM | Customer policy: Action:\* Resource:\* | CRITICAL | Privilege Escalation |
| IAM-007 | IAM | Customer policy: service wildcard | HIGH | Privilege Escalation |
| SG-001 | EC2 | Security group allows all inbound traffic | CRITICAL | Initial Access |
| SG-002 | EC2 | SSH/RDP/DB ports open to 0.0.0.0/0 | CRITICAL / HIGH | Initial Access |
| CT-001 | CloudTrail | No trails configured | CRITICAL | Defense Evasion |
| CT-002 | CloudTrail | Trail logging disabled | HIGH | Defense Evasion |
| CT-003 | CloudTrail | Log file validation disabled | MEDIUM | Defense Evasion |
| CT-004 | CloudTrail | Not integrated with CloudWatch Logs | LOW | Defense Evasion |
| CT-005 | CloudTrail | No S3 bucket configured | HIGH | Defense Evasion |
| CT-006 | CloudTrail | No multi-region trail | HIGH | Defense Evasion |
| RDS-001 | RDS | Instance publicly accessible | CRITICAL | Initial Access |
| RDS-002 | RDS | Storage not encrypted | HIGH | Impact |
| RDS-003 | RDS | Automated backups disabled | MEDIUM | Impact |
| RDS-004 | RDS | Deletion protection disabled | MEDIUM | Impact |
| RDS-005 | RDS | Not Multi-AZ | LOW | Impact |
| RDS-006 | RDS | IAM auth not enabled | LOW | Credential Access |
| RDS-007 | RDS | Manual snapshot unencrypted | MEDIUM | Exfiltration |
| RDS-008 | RDS | Snapshot publicly shared | CRITICAL | Exfiltration |

## Installation

### From source

```bash
git clone https://github.com/your-org/aws-security-auditor
cd aws-security-auditor

# Install dependencies
pip install -r requirements.txt

# Install the CLI tool
pip install -e .
```

### Requirements

- Python 3.9+
- AWS credentials with read-only access to the services being audited

## Configuration

Credentials are resolved in the standard boto3 order:

1. `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` environment variables
2. `~/.aws/credentials` (named profiles via `--profile`)
3. IAM instance role / ECS task role / Web Identity (works on EC2, ECS, Lambda)

### Minimum IAM permissions

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:ListAllMyBuckets",
        "s3:GetBucketLocation",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketAcl",
        "s3:GetBucketEncryption",
        "s3:GetBucketVersioning",
        "s3:GetBucketLogging",
        "iam:GetAccountSummary",
        "iam:GetAccountPasswordPolicy",
        "iam:ListUsers",
        "iam:GetLoginProfile",
        "iam:ListMFADevices",
        "iam:ListAccessKeys",
        "iam:ListPolicies",
        "iam:GetPolicyVersion",
        "ec2:DescribeRegions",
        "ec2:DescribeSecurityGroups",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "rds:DescribeDBInstances",
        "rds:DescribeDBSnapshots",
        "rds:DescribeDBSnapshotAttributes",
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    }
  ]
}
```

## Usage

```bash
# Scan everything using default credentials
aws-auditor

# Use a named AWS profile
aws-auditor --profile prod-readonly

# Scan specific checks only
aws-auditor --checks s3 --checks iam

# Save JSON report to file
aws-auditor --output report.json

# Output raw JSON (useful for piping to jq)
aws-auditor --json | jq '.summary'
aws-auditor --json | jq '.findings[] | select(.severity == "CRITICAL")'

# Only fail CI on CRITICAL findings (not HIGH)
aws-auditor --fail-on critical

# Specific region, no color (for CI logs)
aws-auditor --region eu-west-1 --no-color

# Run in CI: save report + fail on critical/high
aws-auditor --output report.json --fail-on high
```

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | No findings at or above `--fail-on` severity |
| 1 | One or more findings at or above `--fail-on` severity |
| 2 | Credential or configuration error |

### All options

```
Options:
  -p, --profile NAME    AWS named profile
  -r, --region REGION   AWS region
  -c, --checks CHECK    Checks to run: s3, iam, sg, cloudtrail, rds (repeatable)
  -o, --output FILE     Write JSON report to FILE
  --json                Output raw JSON to stdout
  --no-color            Disable ANSI color
  --fail-on LEVEL       Exit 1 if findings >= level (critical/high/medium/low/none)
  -h, --help            Show this message and exit
```

## Example output

See [`example_output/example_report.json`](example_output/example_report.json) for a full sample JSON report.

## CI/CD integration

### GitHub Actions

```yaml
- name: AWS Security Audit
  run: |
    pip install -r requirements.txt
    pip install -e .
    aws-auditor --output audit-report.json --fail-on high --no-color
  env:
    AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}
    AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
    AWS_DEFAULT_REGION: us-east-1

- name: Upload audit report
  uses: actions/upload-artifact@v4
  if: always()
  with:
    name: aws-audit-report
    path: audit-report.json
```

### GitLab CI

```yaml
aws-audit:
  script:
    - pip install -r requirements.txt -e .
    - aws-auditor --output gl-audit.json --fail-on high --no-color
  artifacts:
    when: always
    paths: [gl-audit.json]
```

## Project structure

```
aws-security-auditor/
├── aws_auditor/
│   ├── __init__.py
│   ├── auditor.py          # Orchestrator: session, credential validation, check runner
│   ├── cli.py              # Click CLI entry point
│   ├── models.py           # Finding dataclass, Severity, KillChainPhase enums
│   ├── report.py           # JSON report builder + Rich terminal renderer
│   └── checks/
│       ├── s3.py           # S3 bucket checks
│       ├── iam.py          # IAM users, policies, root account
│       ├── security_groups.py  # EC2 security group checks (all regions)
│       ├── cloudtrail.py   # CloudTrail trail checks
│       └── rds.py          # RDS instance and snapshot checks
├── example_output/
│   └── example_report.json
├── requirements.txt
├── setup.py
└── README.md
```

## License

MIT
