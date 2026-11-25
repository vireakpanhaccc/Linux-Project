# CLAUDE.md — Project Context for Claude Code

> This file is auto-loaded by Claude Code at the start of every session in this
> folder. It primes any session with the project's goal, hard constraints, and
> conventions. Read the companion docs when you need detail:
> **INSTRUCTIONS.md** (build plan), **CHECKS.md** (what each check does + exact
> commands), **SETUP.md** (sandbox + test resources), **RUBRIC.md** (grading),
> **README_TEMPLATE.md** (the deliverable to fill in).

---

## What this project is

A **CYBR 352 Bash scripting project**: an **AWS Cloud Security Posture Scanner**.
One Bash script audits a running AWS account for common misconfigurations and
prints a risk-ranked report. It is a small, focused version of what tools like
Prowler / ScoutSuite / AWS Security Hub do.

- **Main script:** `aws_posture_scan.sh`
- **Language:** Bash (must run on Linux / the sandbox terminal)
- **Due:** Nov 30, 2026
- **Deliverable:** `CYBR352_Project_<GroupName>.zip` (script + README.md + assets)

The point is not just a working script — it is a **portfolio piece** the author
can defend line-by-line in an interview. When helping, **explain the "why,"
don't just emit code.** Prefer teaching the pattern over hiding it.

---

## The environment (READ THIS — it shapes everything)

Running in an **AWS Academy Cloud Architecting sandbox** (course 183378).
Confirmed working on 2026-11-11 via `sts get-caller-identity`, `s3api
list-buckets`, `ec2 describe-security-groups`.

Hard constraints that come from the sandbox:

1. **No IAM user management.** The account acts through an assumed role
   (`voclabs`), not a user you control. You **cannot** create IAM users or their
   access keys. → **Do NOT build IAM-MFA or stale-access-key checks.** They
   cannot produce findings here.
2. **Temporary credentials with a session token** that **rotate every lab
   session.** The script must not assume long-lived creds. See SETUP.md.
3. **Region lock** — usually `us-east-1` (sometimes `us-west-2`). Never hardcode
   a region; read it from a variable / env, default `us-east-1`.
4. **Budget-limited.** Test resources (EC2 volumes, buckets) must be created
   small and **cleaned up** after the demo.
5. **The account starts empty.** A correct scan of an empty account finds
   nothing. To get real findings for the demo, insecure test resources are
   created **by hand** (the author opted out of an auto-setup flag). See SETUP.md.

**Never hardcode** the account ID, ARN, region, or any path. The rubric
penalizes hardcoding, and sandbox values change between sessions.

---

## The three functional sections (the whole scope)

All three are confirmed readable in this sandbox. This is the entire feature set
— do not add IAM/cloud-trail/etc. checks that can't run here.

| # | Section | Detects | Primary command |
|---|---------|---------|-----------------|
| 1 | **S3 exposure** | public buckets, no encryption, no versioning | `aws s3api ...` |
| 2 | **Security-group exposure** | inbound rules open to `0.0.0.0/0` | `aws ec2 describe-security-groups` |
| 3 | **EBS encryption** | unencrypted volumes | `aws ec2 describe-volumes` |

Plus a **preflight section** (dependency + credential + region checks) that
every run does first. See **CHECKS.md** for exact commands, jq parsing,
pass/fail logic, and severity per check.

---

## Conventions for this codebase

**Script header (required, top of file):**
```bash
#!/bin/bash
set -euo pipefail
```

**The `set -e` trap to watch for:** many `aws` calls exit non-zero *legitimately*
when a configuration simply doesn't exist (e.g. `get-bucket-encryption` on an
unencrypted bucket errors). Under `set -e` that would kill the script. **Capture
those with `if ! out=$(cmd 2>/dev/null); then ...treat as a finding...`** or
`cmd || true` — never let an expected "not configured" error abort the run.
This nuance is a key talking point; handle it deliberately.

**Functions (don't write one giant script body):**
- `log_info` / `log_warn` / `log_error` — info to stdout, warnings/errors to **stderr** (`>&2`)
- `check_deps` — verify `aws` and `jq` are installed
- `preflight` — verify creds (`sts get-caller-identity`) + resolve region
- `add_finding <SEVERITY> <RESOURCE> <ISSUE> <RECOMMENDATION>` — record one finding
- `check_s3`, `check_security_groups`, `check_ebs` — the three sections
- `generate_report` — print summary + write log/JSON
- `main` — orchestrates; parses flags

**Severity model:** `CRITICAL` `HIGH` `MEDIUM` `LOW` `INFO`.
Colors: CRITICAL/HIGH = red, MEDIUM = yellow, LOW = blue, INFO/PASS = green.

**Exit codes:** `0` = scan ran, no findings · `1` = scan ran, findings present
(CI-friendly) · `2` = preflight/dependency/usage error.

**Style:** quote all variables (`"$var"`), use `[[ ]]` for tests, `local` inside
functions, no hardcoded paths (use variables / `$(date)` for filenames). Must
pass `shellcheck` clean.

**Dependencies:** `aws` (AWS CLI v2) and `jq` only. Everything else is coreutils.

---

## How to help in this project

- Build **incrementally**: preflight first, then one check function at a time,
  testing each against the live sandbox before moving on.
- When writing a check, **confirm the JSON shape first** by running the raw
  `aws` command, then write the `jq`/parse step against real output.
- Always wire new findings through `add_finding` so the report stays uniform.
- Keep the rubric in view (RUBRIC.md) — every feature should map to points.
- Remind about **credential refresh** if an `aws` call suddenly returns an auth
  error mid-session (the token expired).
- Prefer explanations the author can repeat in an interview.
