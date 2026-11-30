# AWS Cloud Security Posture Scanner

**CYBR 352 — Bash Scripting Project**
**Topic:** AWS cloud security posture scanning (Linux administration / cloud security)

## 1. Overview

`aws_posture_scan.sh` audits one region of a running AWS account for common
security misconfigurations and prints a risk-ranked report. It is read-only: it
never creates, changes or deletes anything in AWS. It checks three areas:

- **S3 exposure** — Block Public Access settings, public bucket policies, public
  ACL grants, explicit default encryption, and versioning
- **Security-group exposure** — inbound rules open to the whole internet
  (`0.0.0.0/0` or `::/0`), ranked by the service they expose
- **EBS encryption** — unencrypted volumes, and whether the account encrypts new
  volumes by default

> **Note on S3 encryption:** since January 2023 Amazon S3 encrypts every new
> object with SSE-S3 by default. The encryption check looks for an explicit,
> auditable default-encryption configuration on each bucket. A MEDIUM finding
> means "no explicit configuration", not "objects are stored in plaintext".

It is a small Bash version of what tools such as Prowler, ScoutSuite and AWS
Security Hub do. Every finding has a severity and a recommended fix. It was
developed and tested in an AWS Academy Cloud Architecting sandbox on Kali Linux.

**What each severity means**

| Severity | Raised when |
|----------|-------------|
| CRITICAL | bucket policy is public · ACL grants AllUsers · security group allows all traffic, or ports 0-65535, from the internet |
| HIGH | S3 Block Public Access missing or incomplete · ACL grants AuthenticatedUsers · port 22, 3389, 3306, 5432, 1433 or 27017 open to the internet |
| MEDIUM | no explicit S3 encryption configuration · unencrypted EBS volume · EBS encryption-by-default off · any other port open to the internet |
| LOW | S3 versioning not enabled |
| INFO | port 80 or 443 open to the internet (normal for a website; reported so you can confirm it is intended) |

**How a run works**

1. Parse the command-line flags (`--help` stops here).
2. Preflight: check that `aws` and `jq` are installed, that the region is valid,
   and that the AWS credentials work. Any failure stops the scan with exit code 2.
3. Run the S3, security-group and EBS checks. Every problem is recorded through
   one function, `add_finding`, so the report stays uniform.
4. Print the report (counts, findings from highest to lowest severity, verdict),
   save it as `posture_report_<timestamp>.log`, and with `--json` also as `.json`.
5. Exit with 0 (no findings) or 1 (findings present).

**Scope and limitations**

- Scans one region per run (choose it with `-r`). S3 bucket listing is account-wide.
- IAM checks (MFA, old access keys) are out of scope: the AWS Academy lab role
  cannot manage IAM users.
- Read-only: the scanner never creates, changes or deletes AWS resources.
- Severities follow the fixed rules in the table above; they are not a full risk
  assessment.
- New S3 buckets already report SSE-S3 default encryption, so the S3 encryption
  check produced no finding in the lab demo (see the note above).

**Team:**

| Name | Student ID | Role |
|------|------------|------|
| [FILL IN: Panha's full name] | [FILL IN: ID] | Member 1 · framework, preflight, report engine, README |
| [FILL IN: Tithya's full name] | [FILL IN: ID] | Member 2 · S3 checks |
| [FILL IN: Kimhorng's full name] | [FILL IN: ID] | Member 3 · security-group and EBS checks |

## 2. Dependencies

| Tool | Purpose | Install |
|------|---------|---------|
| AWS CLI v2 (`aws`) | calls the AWS APIs | `sudo apt install -y awscli` |
| `jq` | parses the JSON that AWS returns | `sudo apt install -y jq` |
| Bash 4+ and coreutils | runs the script (`mapfile`, `[[ ]]`, `mktemp`, `date`) | preinstalled on Kali / Linux |
| `shellcheck` (development only) | static analysis of the script | `sudo apt install -y shellcheck` |

One-line install:

```bash
sudo apt update && sudo apt install -y awscli jq
```

If `aws --version` does not print `aws-cli/2.x`, install AWS CLI v2 with the
official installer:

```bash
curl -fsSL "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o awscliv2.zip
unzip -q awscliv2.zip && sudo ./aws/install --update
```

**Tested with** (Kali Linux, November 2026; the machine that produced the example
output in section 4):

| Tool | Version |
|------|---------|
| Kali Linux | Kali GNU/Linux Rolling |
| AWS CLI | 2.38.1 |
| GNU Bash | 5.3.15 |
| jq | 1.8.2 |
| ShellCheck | 0.11.0 |

**Credentials:** the scanner needs valid AWS credentials in the environment or in
`~/.aws/credentials`. The AWS Academy sandbox gives **temporary** credentials that
change every time the lab starts, so load them again each session from
*AWS Details > AWS CLI* (access key, secret key **and session token**):

```bash
export AWS_ACCESS_KEY_ID=...
export AWS_SECRET_ACCESS_KEY=...
export AWS_SESSION_TOKEN=...
export AWS_DEFAULT_REGION=us-east-1
```

The scanner checks them first and stops with exit code 2 and a fix message if
they are missing or expired.

## 3. Usage

```bash
chmod +x aws_posture_scan.sh
./aws_posture_scan.sh [options]
```

| Option | Description |
|--------|-------------|
| `-h, --help` | show usage and exit |
| `-r, --region <region>` | scan a specific region (default: `AWS_REGION`, then `AWS_DEFAULT_REGION`, then `us-east-1`) |
| `--json` | also write `posture_report_<timestamp>.json` |

Examples:

```bash
./aws_posture_scan.sh                  # scan the default region
./aws_posture_scan.sh -r us-west-2     # scan us-west-2
./aws_posture_scan.sh --json           # also write a JSON report
```

Reports are written to the current directory as `posture_report_<timestamp>.log`
(and `.json` with `--json`). The terminal report is colored (CRITICAL/HIGH red,
MEDIUM yellow, LOW blue, INFO and a clean verdict green); the saved files are plain text.

**Exit codes:** `0` = scan finished, no findings · `1` = scan finished, findings present (any severity, INFO included) · `2` = usage, dependency, credential or runtime error.

## 4. Example Output

**Normal run** (lab account with deliberately weak test resources; `--json` also
writes the JSON report):

```text
$ ./aws_posture_scan.sh --json; echo "exit=$?"
[INFO]  preflight OK: credentials valid, region us-east-1
[INFO]  Checking S3 buckets...
[INFO]  Inspecting S3 bucket: cybr352-test-107629605
[INFO]  Checking security groups in us-east-1...
[INFO]  Checking EBS encryption in us-east-1...

=========== AWS Security Posture Report ===========
Region: us-east-1    Scanned: 2026-11-30 20:56:12 +08
CRITICAL:0  HIGH:2  MEDIUM:2  LOW:1  INFO:1

HIGH      cybr352-test-107629605
          Issue: S3 Block Public Access configuration is absent
          Fix:   Enable all four S3 Block Public Access settings
HIGH      sg-0273f05bc160594a8 (cybr352-temp-29008)
          Issue: Inbound tcp port 22 open to 0.0.0.0/0
          Fix:   Restrict SSH/RDP to a known admin IP or use SSM Session Manager
MEDIUM    vol-05ec6d67988d98efb
          Issue: EBS volume is not encrypted at rest (state: available, AZ: us-east-1a)
          Fix:   Snapshot it, copy the snapshot with encryption on, and replace the volume
MEDIUM    account/us-east-1
          Issue: EBS encryption by default is disabled
          Fix:   Enable EBS encryption by default so new volumes are always encrypted
LOW       cybr352-test-107629605
          Issue: S3 bucket versioning is not enabled (status: Disabled)
          Fix:   Enable versioning to recover from overwrites and deletions
INFO      sg-0273f05bc160594a8 (cybr352-temp-29008)
          Issue: Inbound tcp port 443 open to 0.0.0.0/0
          Fix:   Confirm this public web listener is intended and protected (TLS, WAF)

Verdict: FINDINGS PRESENT - review the items above
[INFO]  Report saved to posture_report_2026-11-30_205612.log
[INFO]  JSON report saved to posture_report_2026-11-30_205612.json
exit=1
```

**Error case** (no AWS credentials available):

```text
$ env -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN \
    AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_CONFIG_FILE=/dev/null \
    ./aws_posture_scan.sh; echo "exit=$?"
[ERROR] AWS credentials are missing or expired.
[ERROR] Fix: Start Lab > AWS Details > AWS CLI, then export AWS_ACCESS_KEY_ID,
[ERROR] AWS_SECRET_ACCESS_KEY and AWS_SESSION_TOKEN again in this terminal.
exit=2
```

**Usage error** (unknown option):

```text
$ ./aws_posture_scan.sh --bogus; echo "exit=$?"
[ERROR] Unknown option: --bogus
Usage: aws_posture_scan.sh [options]

Audits one AWS region for S3, security-group and EBS misconfigurations
and prints a risk-ranked report. Read-only.

Options:
  -h, --help             show this help and exit
  -r, --region REGION    region to scan (default: AWS_REGION, then
                         AWS_DEFAULT_REGION, then us-east-1)
      --json             also write posture_report_<timestamp>.json

Exit codes:
  0  scan finished, no findings
  1  scan finished, findings present (any severity)
  2  usage, dependency, credential or runtime error
exit=2
```

Screenshots of live runs are in `assets/screenshots/`:

| File | Shows |
|------|-------|
| `01_error_no_creds.png` | error run without credentials, exit code 2 |
| `02_baseline.png` | scan of the account before the test resources were created |
| `03_s3_findings.png` | S3 findings for the test bucket |
| `04_sg_findings.png` | security-group findings for the test group |
| `05_ebs_findings.png` | EBS findings for the test volume |
| `06_full_report.png` | full report with counts, verdict and exit code |
| `07_json_report.png` | the JSON report |

## 5. Functions

| Function | What it does | Inputs | Outputs |
|----------|--------------|--------|---------|
| `log_info` | prints a progress message | message | `[INFO]` line on stdout |
| `log_warn` | prints a recoverable problem | message | `[WARN]` line on stderr |
| `log_error` | prints a fatal problem | message | `[ERROR]` line on stderr |
| `check_deps` | checks that `aws` and `jq` are installed | — | exits 2 with an install hint if one is missing |
| `preflight` | checks the region format and that the AWS credentials work | `REGION`, AWS credentials | exits 2 with a fix message on failure |
| `add_finding` | records one finding | severity, resource, issue, recommendation | one tab-separated line in the findings file |
| `check_s3` | lists every bucket and runs the five S3 checks on each | — | findings; returns 2 if buckets cannot be listed |
| `s3_check_public_access_block` | HIGH if Block Public Access is missing or incomplete | bucket name | finding |
| `s3_check_policy_status` | CRITICAL if the bucket policy is public | bucket name | finding, or a warning if it cannot be read |
| `s3_check_acl` | CRITICAL for an AllUsers grant, HIGH for AuthenticatedUsers | bucket name | findings |
| `s3_check_encryption` | MEDIUM if there is no explicit encryption configuration | bucket name | finding |
| `s3_check_versioning` | LOW if versioning is not Enabled | bucket name | finding |
| `check_security_groups` | finds inbound rules open to `0.0.0.0/0` or `::/0` | `REGION` | one finding per open rule |
| `sg_port_in_range` | checks whether a port is inside a rule's port range | port, from, to | exit status 0 (inside) or 1 (outside) |
| `sg_classify_severity` | decides the severity of one internet-open rule | protocol, from, to | `CRITICAL`, `HIGH`, `MEDIUM` or `INFO` |
| `sg_describe_exposure` | turns a rule into readable text | protocol, from, to | e.g. `tcp port 22` |
| `sg_recommendation` | picks a fix that fits the exposed service | severity, from, to | recommendation text |
| `check_ebs` | flags every unencrypted EBS volume | `REGION` | one finding per volume |
| `ebs_check_encryption_default` | MEDIUM if EBS encryption-by-default is off | `REGION` | finding |
| `sev_color` | picks the terminal color for a severity | severity | ANSI color code |
| `print_report` | prints the counts, the findings table and the verdict | `color` or `plain` | report text |
| `generate_report` | counts findings, prints the report, saves the `.log` (and `.json`) | findings file | report files; returns 0 or 1 |
| `write_json_report` | writes the findings as JSON with jq | findings file | `posture_report_<timestamp>.json` |
| `usage` | prints the help text | — | usage text |
| `main` | parses flags and runs every step in order | command-line arguments | exit code 0, 1 or 2 |

## 6. References

- GNU Bash Reference Manual (`man bash`): https://www.gnu.org/software/bash/manual/
- AWS CLI Command Reference: https://docs.aws.amazon.com/cli/latest/reference/
  (`s3api`, `ec2 describe-security-groups`, `ec2 describe-volumes`, `sts get-caller-identity`)
- AWS CLI environment variables: https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-envvars.html
- jq Manual: https://jqlang.github.io/jq/manual/
- Amazon S3 Block Public Access: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html
- Amazon S3 default encryption: https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-encryption-faq.html
- Amazon EBS encryption: https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html
- Security group rules: https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html
- ShellCheck: https://www.shellcheck.net/
- CIS Amazon Web Services Foundations Benchmark (basis for the chosen checks)
- Prowler and ScoutSuite (existing posture scanners used as reference)
