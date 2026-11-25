<!--
  README_TEMPLATE.md  →  rename to README.md when you fill it in.
  This scaffolds all 6 required sections (Documentation = 30 pts).
  Replace every <...> placeholder. Delete these HTML comments before submitting.
  The example output in Section 4 MUST be pasted from a REAL run — graders compare
  it to the script's actual behavior.
-->

# AWS Cloud Security Posture Scanner

**CYBR 352 — Bash Scripting Project**
**Topic:** AWS Cloud Security Posture Scanning (Linux administration / cloud security)

## 1. Overview

`aws_posture_scan.sh` audits a running AWS account for common security
misconfigurations and prints a risk-ranked report. It checks three areas:

- **S3 exposure** — publicly accessible buckets, missing encryption, missing versioning
- **Security-group exposure** — inbound firewall rules open to the whole internet (`0.0.0.0/0`)
- **EBS encryption** — EBS volumes storing data unencrypted at rest

It is a focused Bash implementation of what tools like Prowler and AWS Security
Hub do. Each finding is tagged a severity (CRITICAL/HIGH/MEDIUM/LOW/INFO) with a
recommended fix. Developed and tested in an AWS Academy Cloud Architecting
sandbox.

**Team:**

| Name | Student ID |
|------|------------|
| PANG Narithtithya | <id> |
| <name> | <id> |
| <name> | <id> |

## 2. Dependencies

| Tool | Purpose | Install |
|------|---------|---------|
| AWS CLI v2 (`aws`) | queries AWS service APIs | `sudo apt install awscli` |
| `jq` | parses AWS JSON responses | `sudo apt install jq` |
| coreutils / Bash 4+ | scripting, formatting | preinstalled on Linux |

One-line install:
```bash
sudo apt update && sudo apt install -y awscli jq
```

**Credentials:** requires valid AWS credentials in the environment or
`~/.aws/credentials`. In the AWS Academy sandbox these are **temporary** and must
be re-exported each lab session (access key, secret key, **and session token**)
from the lab's *AWS Details* panel:
```bash
export AWS_ACCESS_KEY_ID=...
export AWS_SECRET_ACCESS_KEY=...
export AWS_SESSION_TOKEN=...
export AWS_DEFAULT_REGION=us-east-1
```

## 3. Usage

```bash
chmod +x aws_posture_scan.sh
./aws_posture_scan.sh [options]
```

| Option | Description |
|--------|-------------|
| `-h, --help` | show usage and exit |
| `-r, --region <region>` | scan a specific region (default: `us-east-1`) |
| `--json` | also write a machine-readable JSON report |

Examples:
```bash
./aws_posture_scan.sh                 # scan default region
./aws_posture_scan.sh -r us-west-2    # scan us-west-2
```

**Exit codes:** `0` = no findings · `1` = findings present · `2` = preflight/usage error.

## 4. Example Output

<!-- Paste a REAL run here. Include BOTH a normal run and an error run. -->

**Normal run (with findings):**
```
<paste actual terminal output: the report table, severity counts, verdict>
```

**Error case (expired/missing credentials):**
```
<paste actual stderr output when creds are missing, showing exit code 2>
```

<!-- Optional but strong: reference screenshots in assets/screenshots/ -->
Screenshots of live runs are in `assets/screenshots/`.

## 5. Functions

| Function | What it does | Inputs | Outputs |
|----------|--------------|--------|---------|
| `log_info` / `log_warn` / `log_error` | leveled logging (warn/error → stderr) | message | formatted log line |
| `check_deps` | verifies `aws` and `jq` are installed | — | exits 2 if missing |
| `preflight` | validates credentials, resolves region | env creds | exits 2 on bad creds |
| `add_finding` | records one finding | severity, resource, issue, recommendation | appends to findings store |
| `check_s3` | audits S3 buckets (public/encryption/versioning) | — | findings |
| `check_security_groups` | flags inbound rules open to `0.0.0.0/0` | — | findings |
| `check_ebs` | flags unencrypted EBS volumes | — | findings |
| `generate_report` | prints summary + table, writes log, sets exit code | findings store | report + exit 0/1 |
| `main` | parses flags, orchestrates the run | `$@` | — |

## 6. References

<!-- Cite what you actually used. Suggestions to start from: -->
- Bash Reference Manual — `man bash`
- AWS CLI Command Reference — https://docs.aws.amazon.com/cli/latest/reference/
  (`s3api`, `ec2 describe-security-groups`, `ec2 describe-volumes`, `sts`)
- `jq` Manual — https://jqlang.github.io/jq/manual/
- AWS S3 Block Public Access — https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html
- AWS EBS encryption — https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html
- ShellCheck — https://www.shellcheck.net/
- CIS AWS Foundations Benchmark (reference for the checks chosen)
- Prowler / ScoutSuite (prior-art posture scanners)
