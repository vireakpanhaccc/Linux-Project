# CYBR 352 Team Work Plan (Three Members)

## 1. Purpose

This document divides the AWS Cloud Security Posture Scanner into three clear
assignments. The goal is to let every member learn and defend their own code
while still producing one consistent final Bash program.

The final submission remains one integrated project:

```text
CYBR352_Project_<GroupName>/
├── aws_posture_scan.sh
├── README.md
├── references.txt
├── posture_report_<timestamp>.log        # optional sample
└── assets/
    └── screenshots/
```

Before working, every member should read these shared references:

1. `CLAUDE.md` — project goal, constraints, and coding conventions.
2. `RUBRIC.md` — the grading requirements.
3. `CHECKS.md` — exact AWS checks and severity rules.
4. `SETUP.md` — AWS Academy credentials, test resources, and cleanup.
5. `INSTRUCTIONS.md` — the original end-to-end build order.

No member should place AWS credentials, account IDs, changing ARNs, or local
computer paths in a source file or screenshot.

---

## 2. Authoritative Development Environment — Kali Linux

The class environment is **Kali Linux**, so Kali is the authoritative platform
for dependency installation, live AWS testing, screenshots, and final
validation. Code may be drafted on another operating system, but it is not
considered verified until it passes on Kali.

### 2.1 Install and verify the required tools

On Kali, update the package index and install the project tools:

```bash
sudo apt update
sudo apt install -y awscli jq shellcheck zip
```

Then record the actual versions used by the team:

```bash
aws --version
bash --version
jq --version
shellcheck --version
zip -v | head -n 2
```

The project requires AWS CLI version 2. If Kali's package reports another major
version, stop and follow the official AWS CLI v2 Linux installation guide
instead of mixing Ubuntu or Debian repositories into Kali.

### 2.2 Kali's terminal shell versus the project shell

Kali commonly opens an interactive **Zsh** terminal. That does not change the
project language: the scanner is a **Bash** script and must begin with:

```bash
#!/bin/bash
set -euo pipefail
```

Run it with either:

```bash
chmod +x aws_posture_scan.sh
./aws_posture_scan.sh
```

or:

```bash
bash aws_posture_scan.sh
```

Do not use `zsh aws_posture_scan.sh`. Environment variables exported in the
Kali terminal, including temporary AWS credentials, are inherited by the Bash
process.

### 2.3 Linux portability rules

- Save scripts with Unix LF line endings.
- Preserve executable permission with `chmod +x`.
- Do not use macOS-only commands or options such as `sed -i ''` or BSD-specific
  `stat` flags.
- Do not hardcode `/home/kali`, a username, or another machine-specific path.
- Use `mktemp` and project-relative paths where appropriate.
- Do not run the scanner with `sudo`; only package installation needs elevated
  privileges.
- Do not add Ubuntu or Debian package repositories to Kali.

### 2.4 Required final Kali test

The following checks must be run in Kali from the final project folder:

```bash
bash -n aws_posture_scan.sh
shellcheck aws_posture_scan.sh
bash --norc aws_posture_scan.sh --help
./aws_posture_scan.sh --help
```

The full authenticated scan, missing/expired-credential error example, finding
demonstrations, report files, and screenshots must also be produced in Kali.

---

## 3. Assignment Summary

| Member | Primary ownership | Main functions/deliverables |
|---|---|---|
| **Member 1 — Integration lead (our role)** | Program foundation, CLI, preflight, findings/report engine, integration, final README, quality checks, and packaging | `log_*`, `check_deps`, `preflight`, `add_finding`, `generate_report`, argument parsing, `main`, final merge |
| **Member 2 — S3 security owner** | S3 enumeration and checks for public exposure, explicit encryption, and versioning; S3 evidence and documentation notes | `check_s3` and any narrowly named `s3_*` helper functions |
| **Member 3 — Network and block-storage owner** | Security-group exposure, EBS encryption, severity classification, and related evidence/documentation notes | `check_security_groups`, `check_ebs`, and narrowly named `sg_*`/`ebs_*` helpers |

This split is intentional:

- Member 1 owns the shared framework so multiple people do not independently
  invent incompatible report formats.
- Member 2 owns S3 because it contains several API calls and expected-error
  cases that form one coherent learning unit.
- Member 3 owns the more complex security-group JSON parsing plus the smaller
  EBS check, producing a workload comparable to Member 2's S3 work.

---

## 4. Shared Integration Contract

All members must code against this contract. Member 1 may refine the internal
implementation, but must tell Members 2 and 3 before changing a public name or
parameter.

### Required global state

```bash
REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
FINDINGS_FILE=""
JSON_OUTPUT=false
```

`FINDINGS_FILE` will be created safely by Member 1 during program startup. A
cleanup trap will remove temporary files. Members 2 and 3 must not create a
second findings format.

### Shared logging functions

```bash
log_info  "message"   # normal progress, stdout
log_warn  "message"   # recoverable concern, stderr
log_error "message"   # fatal/runtime error, stderr
```

### Finding interface

Every security result must use exactly:

```bash
add_finding "SEVERITY" "RESOURCE" "ISSUE" "RECOMMENDATION"
```

Allowed severities:

```text
CRITICAL  HIGH  MEDIUM  LOW  INFO
```

Checks must not print their own separate report tables. They may print progress
using `log_info`, but all findings go through `add_finding`.

### Function return behavior

- A completed check returns `0`, even when it records security findings.
- A fatal AWS/API/parsing failure that prevents the check from running returns
  `2` after a clear `log_error` message.
- Security findings affect the final program exit code through
  `generate_report`; they are not Bash function failures.
- Expected AWS “not configured” responses are findings, not runtime failures.

### Shell standards

All contributions must follow:

```bash
#!/bin/bash
set -euo pipefail
```

- Quote variable expansions: `"$value"`.
- Use `[[ ... ]]` for conditions.
- Declare function variables with `local`.
- Use `if ! output=$(command); then ... fi` for commands whose failure is
  handled deliberately.
- Do not use `eval`.
- Do not parse JSON with `grep`, `sed`, or fragile string matching when `jq`
  can parse it.
- Code must pass `bash -n` and `shellcheck`.
- The target is the Linux AWS Academy environment with Bash 4 or newer.

---

## 5. Member 1 Detailed Responsibility

Member 1 is responsible for the shared program rather than implementing the
other members' AWS checks without coordination.

### 5.1 Foundation

- Create the final directory structure.
- Create the executable `aws_posture_scan.sh`.
- Add strict mode and safe temporary-file cleanup.
- Provide function stubs so Members 2 and 3 know where their code integrates.

### 5.2 CLI and preflight

- Implement `-h`/`--help`, `-r`/`--region`, and `--json`.
- Reject missing region arguments and unknown options with exit code `2`.
- Check for `aws` and `jq` with `command -v`.
- Validate AWS credentials with `aws sts get-caller-identity`.
- Resolve the region from the CLI override, environment, or `us-east-1`
  default without hardcoding it throughout the program.

### 5.3 Finding/report framework

- Implement the tab-separated finding store.
- Count findings by severity.
- Print the readable report.
- Write a timestamped log.
- Produce valid JSON when `--json` is selected.
- Return exit `0` for a clean scan, `1` for findings, and `2` for usage,
  dependency, credential, or fatal runtime errors.

### 5.4 Integration and quality

- Review Member 2 and Member 3 contributions without silently rewriting their
  learning work.
- Resolve interface conflicts with the shared contract.
- Run the integrated scanner and all static checks.
- Finish the README from real output.
- Verify test-resource cleanup.
- Prepare and inspect the final ZIP.

Member 1 must not commit, push, or submit on behalf of the team without the
team's approval.

---

## 6. Member 2 and Member 3 Instruction Files

- Member 2 follows `MEMBER_2_S3_INSTRUCTIONS.md`.
- Member 3 follows `MEMBER_3_NETWORK_EBS_INSTRUCTIONS.md`.

Each file is intentionally self-contained. It tells a coding agent to read the
instructions first and then ask the member to choose one of two modes:

1. **Guided project-based learning** — the agent teaches one checkpoint at a
   time; the member writes or approves the code and can ask questions.
2. **Assisted implementation** — the agent implements only that member's
   assigned portion, but explains every meaningful block and verifies that the
   member can understand and defend it.

Neither mode authorizes the agent to implement the entire team project.

---

## 7. Recommended Integration Schedule

### Milestone A — Contract ready

Member 1 supplies a syntax-valid skeleton with logging, preflight, findings,
and empty check functions.

### Milestone B — Parallel learning work

- Member 2 develops and tests `check_s3`.
- Member 3 develops and tests `check_security_groups` and `check_ebs`.
- Member 1 develops reporting, CLI options, error paths, and offline tests.

If members share one Git repository, use separate branches:

```text
member1/core-integration
member2/s3-checks
member3/network-ebs-checks
```

Do not have all three members edit the same working copy of
`aws_posture_scan.sh` simultaneously.

### Milestone C — Review and merge

Each specialist explains their code to the team, supplies their test evidence,
and hands the contribution to Member 1 for integration.

Recommended merge order:

1. Member 1 core framework.
2. Member 2 S3 functions.
3. Member 3 security-group and EBS functions.
4. Integrated report and exit-code tests.

### Milestone D — Live lab demonstration

The team confirms the AWS caller identity is the Academy lab role before any
test resource is created. Create only small temporary resources, capture real
evidence, clean them up immediately, and verify cleanup.

### Milestone E — Documentation and submission review

All three members verify that README descriptions and example output match the
code they can explain. Member 1 performs the final rubric audit and packaging.

---

## 8. Definition of Done for Every Member

A member's task is not finished until all of the following are true:

- The assigned functions are implemented and integrated through
  `add_finding`.
- Expected AWS errors do not crash the script under `set -euo pipefail`.
- Both positive and negative paths have been tested where feasible.
- `bash -n aws_posture_scan.sh` passes.
- `shellcheck aws_posture_scan.sh` has no new warnings.
- The member supplies real or controlled test evidence.
- The final syntax, ShellCheck, help, and assigned live tests were rerun on
  Kali Linux rather than relying only on another operating system.
- The member can explain the AWS risk, the API response shape, the `jq` logic,
  the severity, and the recommended remediation.
- Temporary AWS resources created by that member have been removed.

