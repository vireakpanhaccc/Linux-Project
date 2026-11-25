# Member 2 Handbook — S3 Security Checks

## Mandatory Instructions for the Coding Agent

If you are a coding agent reading this file, follow this protocol before doing
any implementation:

1. Read this entire file and the shared files `CLAUDE.md`, `CHECKS.md`,
   `RUBRIC.md`, `SETUP.md`, and `TEAM_WORK_PLAN.md`.
2. Inspect the current `aws_posture_scan.sh` if it exists, but do not edit it
   yet.
3. Ask Member 2 this question and wait for the answer:

> I have read your S3 assignment. Which working mode do you want?
> **A. Guided project-based learning (recommended):** I explain one checkpoint,
> give you a small code pattern, and let you write or approve it before we test
> and continue.
> **B. Assisted implementation:** I implement only your assigned S3 portion,
> explain each meaningful block and test, and then review the finished code with
> you so you can defend it.

4. Do not assume a mode. Do not edit project files before Member 2 chooses.
5. In either mode, answer follow-up questions in plain language and connect the
   Bash code to the AWS security reason behind it.
6. Before creating, changing, or deleting a live AWS resource, show the exact
   commands and ask for confirmation. Confirm the caller identity is the AWS
   Academy lab role, never a personal or production account.
7. Work only on Member 2's scope. Do not silently complete Member 1's framework,
   Member 3's checks, the final README, Git push, or submission.

### Behavior in Mode A — Guided project-based learning

- Teach one numbered checkpoint at a time.
- Start by asking the member what they think the AWS command or JSON field
  means.
- Explain the concept and show a small example.
- Let the member type the code when practical, or provide a focused block for
  them to paste and study.
- Test that checkpoint before moving forward.
- Ask a short comprehension question such as “Why must this failure be handled
  inside an `if` when strict mode is enabled?”
- Wait for the member's confirmation between major checkpoints.

### Behavior in Mode B — Assisted implementation

- State the files and functions you will change.
- Implement only the S3 assignment in coherent checkpoints.
- After every meaningful change, explain what changed, why it is secure, and
  how it behaves under `set -euo pipefail`.
- Run syntax and static checks.
- Finish with a walkthrough and three to five review questions.
- Do not describe unexplained generated code as complete.

---

## 1. Your Role and Learning Goals

You own the S3 section of the scanner. Your code will enumerate all buckets
visible to the current AWS identity and assess three areas:

1. **Public exposure controls** — Block Public Access, public policy status,
   and public ACL grants.
2. **Encryption at rest** — whether the bucket has an explicit server-side
   encryption configuration.
3. **Versioning** — whether recovery protection is enabled.

By the end, you should be able to explain:

- Why an S3 bucket can become public through more than one mechanism.
- Why “no configuration found” is sometimes a security finding rather than a
  program error.
- How `set -e` can accidentally terminate a scanner.
- How `jq -e` turns a JSON condition into a useful Bash success/failure status.
- Why current S3 default encryption does not make an explicit-encryption check
  meaningless.

---

## 2. Scope and Boundaries

### You may implement

```bash
check_s3
```

If helpers make the code easier to understand, name them with an `s3_` prefix,
for example:

```bash
s3_check_public_access
s3_check_encryption
s3_check_versioning
```

### You must use from Member 1

```bash
REGION
log_info
log_warn
log_error
add_finding
```

### Do not implement or replace

- CLI parsing or `main`.
- Credential/dependency preflight.
- The findings file format.
- Final report generation.
- Security-group or EBS logic.
- Git push or project submission.

If a shared function is missing, stop and tell Member 1 what contract is
needed. A temporary local stub may be used for isolated learning tests, but it
must not be committed as a replacement for Member 1's implementation.

---

## 3. Kali Linux Readiness Check

Kali Linux is the required final environment for this class. Complete this
checkpoint before writing or testing the S3 functions.

### 3.1 Install dependencies when necessary

```bash
sudo apt update
sudo apt install -y awscli jq shellcheck zip
```

Do not install tools from Ubuntu repositories or add Ubuntu repositories to
Kali. If the tools are already installed, do not reinstall them unnecessarily.

### 3.2 Record and verify versions

```bash
printf 'Interactive shell: %s\n' "$SHELL"
aws --version
bash --version
jq --version
shellcheck --version
```

Confirm that `aws --version` reports AWS CLI version 2. If it does not, stop
and use the official AWS CLI v2 Linux installation instructions.

### 3.3 Use Bash even when Kali opens Zsh

Kali commonly opens Zsh as the interactive terminal. The project is still a
Bash program. Keep this header:

```bash
#!/bin/bash
set -euo pipefail
```

Run the scanner with:

```bash
chmod +x aws_posture_scan.sh
./aws_posture_scan.sh
```

or:

```bash
bash aws_posture_scan.sh
```

Never test it with `zsh aws_posture_scan.sh`, because Zsh and Bash do not
interpret every array, condition, and strict-mode behavior identically.

### 3.4 Kali portability requirements

- Use Unix LF line endings.
- Do not hardcode `/home/kali` or a specific username.
- Do not use macOS-specific `sed`, `stat`, or path behavior.
- The scanner itself must run as the normal Kali user, not through `sudo`.
- Temporary AWS credentials exported in the current Zsh terminal will be
  inherited by the Bash script.

Kali readiness is complete when all four version commands work and this test
passes on the current skeleton:

```bash
bash -n aws_posture_scan.sh
```

---

## 4. Required Finding Rules

| Condition | Severity | Resource |
|---|---|---|
| Any of the four Block Public Access flags is false, or the configuration is absent | `HIGH` | Bucket name |
| Bucket policy status reports public | `CRITICAL` | Bucket name |
| ACL grants access to `AllUsers` | `CRITICAL` | Bucket name |
| ACL grants access to `AuthenticatedUsers` | `HIGH` | Bucket name |
| Explicit encryption configuration is absent | `MEDIUM` | Bucket name |
| Versioning is not `Enabled` | `LOW` | Bucket name |

Use one clear finding per failed control. Avoid printing secrets or full bucket
policies in findings.

Recommended messages should be actionable, for example:

```bash
add_finding "HIGH" "$bucket" \
  "S3 Block Public Access is missing or incomplete" \
  "Enable all four S3 Block Public Access settings"
```

---

## 5. Checkpoint 1 — Understand the Raw AWS Data

Run read-only commands first. Do not write parsing code against an assumed JSON
shape.

```bash
aws sts get-caller-identity
aws s3api list-buckets --output json
```

For one test bucket, inspect:

```bash
aws s3api get-public-access-block --bucket "$BUCKET"
aws s3api get-bucket-policy-status --bucket "$BUCKET"
aws s3api get-bucket-acl --bucket "$BUCKET"
aws s3api get-bucket-encryption --bucket "$BUCKET"
aws s3api get-bucket-versioning --bucket "$BUCKET"
```

Some commands may fail when a configuration does not exist. Record which
failure is expected. Do not paste credentials or account identifiers into the
project.

Checkpoint questions:

1. Which command returns a list of bucket names?
2. Which missing configurations should become findings?
3. Which missing object, such as a bucket policy, may simply mean there is no
   policy to evaluate?

---

## 6. Checkpoint 2 — Enumerate Buckets Safely

Use one AWS call to obtain bucket names. Bucket names cannot contain spaces, so
AWS CLI text output can be converted into a Bash array safely with `read -a`.

Detailed pattern:

```bash
check_s3() {
    log_info "Checking S3 bucket security..."

    local bucket_output
    local -a buckets=()
    local bucket

    if ! bucket_output=$(aws s3api list-buckets \
        --query 'Buckets[].Name' --output text); then
        log_error "Unable to list S3 buckets"
        return 2
    fi

    if [[ -z "$bucket_output" || "$bucket_output" == "None" ]]; then
        log_info "No S3 buckets found"
        return 0
    fi

    read -r -a buckets <<< "$bucket_output"

    for bucket in "${buckets[@]}"; do
        log_info "Inspecting S3 bucket: $bucket"
        # Call the three focused helpers here.
    done
}
```

Learning points:

- The assignment is quoted so command output remains one string.
- `read -r -a` intentionally splits that string into an array.
- `"${buckets[@]}"` safely expands one bucket per loop iteration.
- A failure to list buckets is a runtime problem, not a security finding.

After adding this code, run:

```bash
bash -n aws_posture_scan.sh
shellcheck aws_posture_scan.sh
```

---

## 7. Checkpoint 3 — Block Public Access

The response contains four Boolean values:

```json
{
  "PublicAccessBlockConfiguration": {
    "BlockPublicAcls": true,
    "IgnorePublicAcls": true,
    "BlockPublicPolicy": true,
    "RestrictPublicBuckets": true
  }
}
```

All four should be true. An absent configuration is also a finding. Use an
`if` assignment so an expected nonzero AWS exit does not terminate the whole
program under `set -e`.

Implementation pattern:

```bash
s3_check_public_access_block() {
    local bucket="$1"
    local block_json

    if ! block_json=$(aws s3api get-public-access-block \
        --bucket "$bucket" 2>/dev/null); then
        add_finding "HIGH" "$bucket" \
          "S3 Block Public Access configuration is absent" \
          "Enable all four S3 Block Public Access settings"
        return 0
    fi

    if ! jq -e '
        .PublicAccessBlockConfiguration
        | [
            .BlockPublicAcls,
            .IgnorePublicAcls,
            .BlockPublicPolicy,
            .RestrictPublicBuckets
          ]
        | all(. == true)
    ' >/dev/null <<< "$block_json"; then
        add_finding "HIGH" "$bucket" \
          "S3 Block Public Access configuration is incomplete" \
          "Set all four S3 Block Public Access controls to true"
    fi
}
```

Be prepared to explain why the helper returns `0` after recording a finding:
the scan succeeded; it discovered a security problem.

---

## 8. Checkpoint 4 — Public Bucket Policy

The important JSON field is:

```text
.PolicyStatus.IsPublic
```

Pattern:

```bash
s3_check_policy_status() {
    local bucket="$1"
    local policy_result

    if policy_result=$(aws s3api get-bucket-policy-status \
        --bucket "$bucket" 2>/dev/null); then
        if jq -e '.PolicyStatus.IsPublic == true' \
            >/dev/null <<< "$policy_result"; then
            add_finding "CRITICAL" "$bucket" \
              "S3 bucket policy allows public access" \
              "Remove public policy statements and enable Block Public Access"
        fi
    else
        # A bucket with no policy commonly returns a nonzero status. That alone
        # does not prove public access, so do not create a false finding.
        log_info "No readable public-policy status for bucket: $bucket"
    fi
}
```

Advanced improvement: capture stderr and distinguish `NoSuchBucketPolicy` from
`AccessDenied`. `NoSuchBucketPolicy` is normal; `AccessDenied` should produce a
warning that the control could not be assessed. Do not label all command
failures as “safe.”

---

## 9. Checkpoint 5 — Public ACL Grants

ACL exposure is indicated by either URI:

```text
http://acs.amazonaws.com/groups/global/AllUsers
http://acs.amazonaws.com/groups/global/AuthenticatedUsers
```

Use `jq` to extract matching URIs rather than matching the entire JSON as text.

```bash
s3_check_acl() {
    local bucket="$1"
    local acl_json
    local -a public_grants=()
    local grant

    if ! acl_json=$(aws s3api get-bucket-acl --bucket "$bucket"); then
        log_error "Unable to read the ACL for S3 bucket: $bucket"
        return 2
    fi

    mapfile -t public_grants < <(
        jq -r '
          .Grants[]?
          | .Grantee.URI? // empty
          | select(test("AllUsers$|AuthenticatedUsers$"))
        ' <<< "$acl_json"
    )

    for grant in "${public_grants[@]}"; do
        if [[ "$grant" == */AllUsers ]]; then
            add_finding "CRITICAL" "$bucket" \
              "S3 ACL grants access to everyone" \
              "Remove the AllUsers ACL grant and enable Block Public Access"
        elif [[ "$grant" == */AuthenticatedUsers ]]; then
            add_finding "HIGH" "$bucket" \
              "S3 ACL grants access to any AWS-authenticated user" \
              "Remove the AuthenticatedUsers ACL grant"
        fi
    done
}
```

The target lab uses Bash 4+, where `mapfile` is available. Check `jq` errors
during testing; malformed JSON should not be silently accepted.

---

## 10. Checkpoint 6 — Explicit Encryption

`get-bucket-encryption` returns a nonzero status when no explicit encryption
configuration exists. Under the project specification, that response becomes a
`MEDIUM` finding.

```bash
s3_check_encryption() {
    local bucket="$1"
    local encryption_json

    if ! encryption_json=$(aws s3api get-bucket-encryption \
        --bucket "$bucket" 2>/dev/null); then
        add_finding "MEDIUM" "$bucket" \
          "S3 bucket has no explicit encryption configuration" \
          "Configure default bucket encryption with SSE-S3 or SSE-KMS"
        return 0
    fi

    if ! jq -e '
        .ServerSideEncryptionConfiguration.Rules
        | type == "array" and length > 0
    ' >/dev/null <<< "$encryption_json"; then
        add_finding "MEDIUM" "$bucket" \
          "S3 encryption configuration could not be validated" \
          "Review and configure default bucket encryption"
    fi
}
```

Documentation nuance: Amazon S3 now encrypts new objects with SSE-S3 by
default. This project deliberately checks for an explicit bucket encryption
configuration so the desired control is visible and auditable. State that
clearly in the README instead of claiming that absent configuration always
means stored objects are literally plaintext.

---

## 11. Checkpoint 7 — Versioning

An unversioned bucket often returns `{}`. Convert an absent status into a clear
value and require exactly `Enabled`.

```bash
s3_check_versioning() {
    local bucket="$1"
    local versioning_json
    local status

    if ! versioning_json=$(aws s3api get-bucket-versioning \
        --bucket "$bucket"); then
        log_error "Unable to read versioning for S3 bucket: $bucket"
        return 2
    fi

    status=$(jq -r '.Status // "Disabled"' <<< "$versioning_json")

    if [[ "$status" != "Enabled" ]]; then
        add_finding "LOW" "$bucket" \
          "S3 bucket versioning is not enabled (status: $status)" \
          "Enable versioning to improve recovery from overwrite or deletion"
    fi
}
```

Explain the difference between `Suspended` and never enabled: both fail this
control, but `Suspended` may still leave older object versions in the bucket.

---

## 12. Checkpoint 8 — Assemble `check_s3`

After each helper is individually understood and tested, call them inside the
bucket loop:

```bash
for bucket in "${buckets[@]}"; do
    log_info "Inspecting S3 bucket: $bucket"
    s3_check_public_access_block "$bucket" || return 2
    s3_check_policy_status "$bucket" || return 2
    s3_check_acl "$bucket" || return 2
    s3_check_encryption "$bucket" || return 2
    s3_check_versioning "$bucket" || return 2
done
```

The `|| return 2` clauses make fatal helper failures explicit without treating
recorded security findings as failures.

---

## 13. Testing Plan

### 13.1 Static tests

Run after every checkpoint:

```bash
bash -n aws_posture_scan.sh
shellcheck aws_posture_scan.sh
```

These commands may be used during development on another computer, but the
recorded final results must come from Kali Linux.

### 13.2 Required behavior tests

Test and record:

1. No buckets: the function finishes successfully and reports no S3 findings.
2. Protected bucket: all four public-access flags true, encryption configured,
   and versioning enabled.
3. Missing public-access block: `HIGH`.
4. Public policy: `CRITICAL`, if the lab permits this safe demonstration.
5. Public ACL: correct `CRITICAL` or `HIGH`, if the lab permits it.
6. Missing explicit encryption configuration: `MEDIUM`.
7. Disabled or suspended versioning: `LOW`.
8. API failure: a meaningful error, not an unexplained strict-mode exit.

### 13.3 Safe live test resource

Only after confirmation, create an empty uniquely named lab bucket. Merely
omitting protective configuration is enough to demonstrate findings; do not
upload real data.

```bash
BUCKET="cybr352-s3-test-$RANDOM$RANDOM"

if [[ "$REGION" == "us-east-1" ]]; then
    aws s3api create-bucket --bucket "$BUCKET" --region "$REGION"
else
    aws s3api create-bucket --bucket "$BUCKET" --region "$REGION" \
      --create-bucket-configuration "LocationConstraint=$REGION"
fi

aws s3api delete-public-access-block --bucket "$BUCKET" 2>/dev/null || true
```

Run the scanner, preserve the terminal output needed by the team, and then
clean up immediately:

```bash
aws s3 rb "s3://$BUCKET" --force
```

Verify removal:

```bash
aws s3api head-bucket --bucket "$BUCKET"
```

The verification should fail because the bucket no longer exists or is no
longer accessible. Never reuse a personal or production bucket.

---

## 14. Handoff to Member 1

Supply all of the following:

- The S3 functions or a focused Git commit/patch.
- Kali Linux `bash -n` and `shellcheck` results.
- A short test matrix showing expected and observed findings.
- Real terminal output with account identifiers redacted if needed.
- Two or three README-ready sentences explaining S3 coverage and the default
  encryption nuance.
- Confirmation that the temporary bucket was deleted.
- Confirmation that the final live S3 output was produced by running the Bash
  scanner in Kali, not by passing the script to Zsh.
- Known limitations, such as permissions that prevented policy/ACL testing.

Do not claim completion if cleanup or a required error path is still unknown.

---

## 15. Final Knowledge Review

Before handoff, Member 2 should be able to answer:

1. Why does missing Block Public Access produce a finding even if no public
   policy currently exists?
2. Why must `get-bucket-encryption` be wrapped in a condition under `set -e`?
3. What is the difference between `AllUsers` and `AuthenticatedUsers`?
4. Why does a missing bucket policy not automatically mean the bucket is
   public?
5. What does `jq -e` add compared with ordinary `jq` output?
6. Why is versioning a recovery control rather than an access-control feature?

