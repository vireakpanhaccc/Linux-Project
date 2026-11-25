# Member 3 Handbook — Security Groups and EBS Encryption

## Mandatory Instructions for the Coding Agent

If you are a coding agent reading this file, follow this protocol before doing
any implementation:

1. Read this entire file and the shared files `CLAUDE.md`, `CHECKS.md`,
   `RUBRIC.md`, `SETUP.md`, and `TEAM_WORK_PLAN.md`.
2. Inspect the current `aws_posture_scan.sh` if it exists, but do not edit it
   yet.
3. Ask Member 3 this question and wait for the answer:

> I have read your security-group and EBS assignment. Which working mode do you
> want?
> **A. Guided project-based learning (recommended):** I explain one checkpoint,
> give you a small code pattern, and let you write or approve it before we test
> and continue.
> **B. Assisted implementation:** I implement only your assigned network and
> EBS portion, explain each meaningful block and test, and then review the
> finished code with you so you can defend it.

4. Do not assume a mode. Do not edit project files before Member 3 chooses.
5. In either mode, answer follow-up questions in plain language and connect the
   code to the underlying firewall or encryption risk.
6. Before creating, changing, or deleting a live AWS resource, show the exact
   commands and ask for confirmation. Confirm the caller identity is the AWS
   Academy lab role, never a personal or production account.
7. Work only on Member 3's scope. Do not silently complete Member 1's framework,
   Member 2's S3 checks, the final README, Git push, or submission.

### Behavior in Mode A — Guided project-based learning

- Teach one numbered checkpoint at a time.
- Ask the member to predict the JSON shape, severity, or result before showing
  the solution.
- Provide focused code blocks rather than dumping an unexplained final script.
- Test each checkpoint and discuss failures.
- Ask a short comprehension question before continuing.
- Wait for confirmation between the security-group section and EBS section.

### Behavior in Mode B — Assisted implementation

- State the files and functions you will change.
- Implement only the assigned functions in coherent checkpoints.
- Explain every non-obvious `jq` expression, Bash range test, and handled AWS
  failure.
- Run syntax and static checks.
- Finish with a walkthrough and three to five review questions.
- Do not describe unexplained generated code as complete.

---

## 1. Your Role and Learning Goals

You own two related infrastructure-security sections:

1. **Security-group exposure** — find inbound firewall rules open to the entire
   IPv4 or IPv6 internet and rank them based on the exposed service.
2. **EBS encryption** — find unencrypted block-storage volumes and check whether
   encryption is enabled by default for new volumes.

By the end, you should be able to explain:

- Why `0.0.0.0/0` and `::/0` mean the whole internet.
- Why an open web port is not ranked the same as open SSH or a database port.
- Why port ranges must be tested for inclusion, not only exact equality.
- Why `IpProtocol == "-1"` represents all protocols and normally all ports.
- Why an unencrypted EBS volume cannot simply be encrypted in place.
- How account-level encryption-by-default reduces future risk.

---

## 2. Scope and Boundaries

### You may implement

```bash
check_security_groups
check_ebs
```

Recommended narrowly scoped helpers:

```bash
sg_port_in_range
sg_classify_severity
sg_describe_exposure
ebs_check_encryption_default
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
- Dependency and credential preflight.
- The findings file format or report generator.
- S3 checks.
- Git push or final submission.

If a shared function is missing, tell Member 1. A temporary local stub is
acceptable for isolated testing but must not replace the shared implementation.

---

## 3. Kali Linux Readiness Check

Kali Linux is the required final environment for this class. Complete this
checkpoint before writing or testing the security-group and EBS functions.

### 3.1 Install dependencies when necessary

```bash
sudo apt update
sudo apt install -y awscli jq shellcheck zip
```

Do not install tools from Ubuntu repositories or add Ubuntu repositories to
Kali. If the tools are already present, verify them rather than reinstalling
them unnecessarily.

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

Kali commonly opens Zsh as the interactive terminal. The scanner remains a
Bash program and must keep:

```bash
#!/bin/bash
set -euo pipefail
```

Run it with:

```bash
chmod +x aws_posture_scan.sh
./aws_posture_scan.sh
```

or:

```bash
bash aws_posture_scan.sh
```

Do not run `zsh aws_posture_scan.sh`. Bash arrays, `mapfile`, `[[ ]]`, process
substitution, and strict-mode behavior must be evaluated by Bash.

### 3.4 Kali portability requirements

- Use Unix LF line endings.
- Do not hardcode `/home/kali`, a username, or a VM-specific path.
- Do not use macOS-specific `sed`, `stat`, or filesystem behavior.
- Run the scanner as the normal Kali user, not with `sudo`.
- Temporary AWS credentials exported in the current Zsh terminal will be
  inherited by the Bash script.

Kali readiness is complete when all version commands work and this test passes:

```bash
bash -n aws_posture_scan.sh
```

---

## 4. Required Severity Rules

### Security groups

| Internet-exposed rule | Severity |
|---|---|
| `IpProtocol == "-1"`, or a numeric range representing all ports | `CRITICAL` |
| SSH 22 or RDP 3389 included in the range | `HIGH` |
| Database port 3306, 5432, 1433, or 27017 included in the range | `HIGH` |
| Exactly web port 80 or 443 | `INFO` |
| Other internet-exposed service/range | `MEDIUM` |

Sensitive ports take priority. For example, a range `1-100` contains port 22,
so it is `HIGH`; it is not merely an `INFO` web finding because it also includes
port 80.

### EBS

| Condition | Severity |
|---|---|
| An EBS volume has `Encrypted == false` | `MEDIUM` |
| Account EBS encryption-by-default is false | `MEDIUM` |

---

## 5. Checkpoint 1 — Inspect Raw AWS Responses

Start with read-only commands:

```bash
aws sts get-caller-identity
aws ec2 describe-security-groups --region "$REGION" --output json
aws ec2 describe-volumes --region "$REGION" --output json
aws ec2 get-ebs-encryption-by-default --region "$REGION"
```

In the security-group JSON, find:

```text
SecurityGroups[]
GroupId
GroupName
IpPermissions[]
IpProtocol
FromPort
ToPort
IpRanges[].CidrIp
Ipv6Ranges[].CidrIpv6
```

In the EBS JSON, find:

```text
Volumes[]
VolumeId
Encrypted
State
AvailabilityZone
```

Checkpoint questions:

1. Which array describes inbound security-group rules?
2. Why can `FromPort` and `ToPort` be absent?
3. Is `Encrypted` a string or a JSON Boolean?

---

## 6. Checkpoint 2 — Extract Internet-Exposed Rules

Fetch security groups once, then parse locally. This avoids repeated API calls
and makes the scan consistent.

```bash
local groups_json

if ! groups_json=$(aws ec2 describe-security-groups \
    --region "$REGION" --output json); then
    log_error "Unable to describe EC2 security groups in region: $REGION"
    return 2
fi
```

The following `jq` expression emits one tab-separated row for every rule/source
pair exposed to the entire internet:

```jq
.SecurityGroups[] as $sg
| $sg.IpPermissions[]? as $permission
| (
    [
      $permission.IpRanges[]?.CidrIp
      | select(. == "0.0.0.0/0")
    ]
    +
    [
      $permission.Ipv6Ranges[]?.CidrIpv6
      | select(. == "::/0")
    ]
  )[]? as $cidr
| [
    $sg.GroupId,
    ($sg.GroupName // "unnamed"),
    ($permission.IpProtocol // "-1"),
    ($permission.FromPort // "all"),
    ($permission.ToPort // "all"),
    $cidr
  ]
| @tsv
```

Study the expression in pieces:

- `[]?` safely iterates optional arrays.
- `as $permission` preserves the whole permission while sources are expanded.
- The two arrays collect world-open IPv4 and IPv6 CIDRs.
- `// "all"` represents missing port fields for all-protocol rules.
- `@tsv` creates fields that Bash can read with `IFS=$'\t'`.

Avoid piping directly into a `while` loop if you need to update ordinary Bash
variables inside the loop, because pipelines often run the loop in a subshell.
Writing findings to Member 1's shared file works, but using `mapfile` makes the
control flow easier to understand.

---

## 7. Checkpoint 3 — Port-Range Helper

A security-group rule may expose a range, so test whether a sensitive port is
inside it.

```bash
sg_port_in_range() {
    local target_port="$1"
    local from_port="$2"
    local to_port="$3"

    [[ "$from_port" =~ ^[0-9]+$ ]] || return 1
    [[ "$to_port" =~ ^[0-9]+$ ]] || return 1

    (( from_port <= target_port && target_port <= to_port ))
}
```

This helper returns success (`0`) when the target port is included. In Bash,
`0` means true/success and nonzero means false/failure.

Test examples:

```bash
sg_port_in_range 22 22 22       # success
sg_port_in_range 22 1 100       # success
sg_port_in_range 22 80 443      # failure
sg_port_in_range 22 all all     # failure; handled separately as all traffic
```

---

## 8. Checkpoint 4 — Severity Classification

Implement rules in highest-risk-first order:

```bash
sg_classify_severity() {
    local protocol="$1"
    local from_port="$2"
    local to_port="$3"
    local sensitive_port

    if [[ "$protocol" == "-1" ]]; then
        printf '%s\n' "CRITICAL"
        return 0
    fi

    if [[ "$from_port" =~ ^[0-9]+$ && "$to_port" =~ ^[0-9]+$ ]] \
        && (( from_port == 0 && to_port == 65535 )); then
        printf '%s\n' "CRITICAL"
        return 0
    fi

    for sensitive_port in 22 3389 3306 5432 1433 27017; do
        if sg_port_in_range "$sensitive_port" "$from_port" "$to_port"; then
            printf '%s\n' "HIGH"
            return 0
        fi
    done

    if [[ "$from_port" == "$to_port" ]] \
        && [[ "$from_port" == "80" || "$from_port" == "443" ]]; then
        printf '%s\n' "INFO"
        return 0
    fi

    printf '%s\n' "MEDIUM"
}
```

Why order matters: a wide range containing SSH must be classified before the
code checks whether it happens to contain a normal web port.

---

## 9. Checkpoint 5 — Build `check_security_groups`

Detailed structure:

```bash
check_security_groups() {
    log_info "Checking EC2 security-group exposure in region: $REGION"

    local groups_json
    local -a exposed_rules=()
    local rule group_id group_name protocol from_port to_port cidr
    local severity issue recommendation

    if ! groups_json=$(aws ec2 describe-security-groups \
        --region "$REGION" --output json); then
        log_error "Unable to describe EC2 security groups in region: $REGION"
        return 2
    fi

    mapfile -t exposed_rules < <(
        jq -r '
          .SecurityGroups[] as $sg
          | $sg.IpPermissions[]? as $permission
          | (
              [$permission.IpRanges[]?.CidrIp
                | select(. == "0.0.0.0/0")]
              +
              [$permission.Ipv6Ranges[]?.CidrIpv6
                | select(. == "::/0")]
            )[]? as $cidr
          | [
              $sg.GroupId,
              ($sg.GroupName // "unnamed"),
              ($permission.IpProtocol // "-1"),
              ($permission.FromPort // "all"),
              ($permission.ToPort // "all"),
              $cidr
            ]
          | @tsv
        ' <<< "$groups_json"
    )

    if ((${#exposed_rules[@]} == 0)); then
        log_info "No internet-exposed security-group rules found"
        return 0
    fi

    for rule in "${exposed_rules[@]}"; do
        IFS=$'\t' read -r group_id group_name protocol \
            from_port to_port cidr <<< "$rule"

        severity=$(sg_classify_severity \
            "$protocol" "$from_port" "$to_port")

        issue="Inbound protocol $protocol ports $from_port-$to_port are open to $cidr"
        recommendation="Restrict the source CIDR and allow only required ports"

        add_finding "$severity" "$group_id ($group_name)" \
            "$issue" "$recommendation"
    done
}
```

Test `jq` independently so malformed output cannot silently look like a clean
account. A production-quality refinement is to capture the `jq` result and
check its exit status before loading the array.

Consider using more specific recommendations:

- SSH/RDP: restrict to a known administrator IP or use a managed access path.
- Databases: allow only the application security group or private subnet.
- All traffic: replace with least-privilege protocol and port rules.
- Web: confirm the public listener is intentional and protected.

---

## 10. Checkpoint 6 — Enumerate EBS Volumes

Fetch volumes once and extract only the fields needed by the report.

```bash
local volumes_json

if ! volumes_json=$(aws ec2 describe-volumes \
    --region "$REGION" --output json); then
    log_error "Unable to describe EBS volumes in region: $REGION"
    return 2
fi
```

Useful `jq` filter:

```jq
.Volumes[]?
| select(.Encrypted == false)
| [
    .VolumeId,
    (.State // "unknown"),
    (.AvailabilityZone // "unknown")
  ]
| @tsv
```

Important: `.Encrypted` is a Boolean. Do not compare it to the string
`"false"`.

---

## 11. Checkpoint 7 — Check Encryption by Default

The account-level command returns:

```json
{
  "EbsEncryptionByDefault": true
}
```

Use the Boolean value directly:

```bash
ebs_check_encryption_default() {
    local default_json

    if ! default_json=$(aws ec2 get-ebs-encryption-by-default \
        --region "$REGION"); then
        log_error "Unable to read EBS encryption-by-default in region: $REGION"
        return 2
    fi

    if ! jq -e '.EbsEncryptionByDefault == true' \
        >/dev/null <<< "$default_json"; then
        add_finding "MEDIUM" "account/$REGION" \
          "EBS encryption by default is disabled" \
          "Enable EBS encryption by default for new volumes"
    fi
}
```

This control is preventive: it protects future volumes but does not
retroactively encrypt existing unencrypted volumes.

---

## 12. Checkpoint 8 — Build `check_ebs`

```bash
check_ebs() {
    log_info "Checking EBS encryption in region: $REGION"

    local volumes_json
    local -a unencrypted_volumes=()
    local row volume_id state availability_zone

    if ! volumes_json=$(aws ec2 describe-volumes \
        --region "$REGION" --output json); then
        log_error "Unable to describe EBS volumes in region: $REGION"
        return 2
    fi

    mapfile -t unencrypted_volumes < <(
        jq -r '
          .Volumes[]?
          | select(.Encrypted == false)
          | [
              .VolumeId,
              (.State // "unknown"),
              (.AvailabilityZone // "unknown")
            ]
          | @tsv
        ' <<< "$volumes_json"
    )

    for row in "${unencrypted_volumes[@]}"; do
        IFS=$'\t' read -r volume_id state availability_zone <<< "$row"

        add_finding "MEDIUM" "$volume_id" \
          "EBS volume is unencrypted (state: $state, AZ: $availability_zone)" \
          "Create an encrypted snapshot/copy and replace the unencrypted volume"
    done

    ebs_check_encryption_default || return 2
}
```

An existing EBS volume normally cannot be encrypted in place. The usual
remediation is to snapshot it, copy the snapshot with encryption enabled, and
create a replacement encrypted volume.

---

## 13. Testing Plan

### 13.1 Static tests

Run after every checkpoint:

```bash
bash -n aws_posture_scan.sh
shellcheck aws_posture_scan.sh
```

Development checks may also be run elsewhere, but the recorded final results
must come from Kali Linux.

### 13.2 Security-group behavior tests

Verify at least:

1. No world-open inbound rules: no security-group finding.
2. `-1` protocol open to the world: `CRITICAL`.
3. Port 22, 3389, or a database port open to the world: `HIGH`.
4. Exact port 80 or 443 open to the world: `INFO`.
5. Another port open to the world: `MEDIUM`.
6. IPv6 `::/0`: detected just like IPv4.
7. A sensitive port inside a range: correct `HIGH` classification.
8. A private CIDR such as `10.0.0.0/8`: not treated as whole-internet access.

### 13.3 EBS behavior tests

Verify:

1. No volumes: the check succeeds without a volume finding.
2. Encrypted volume: no unencrypted-volume finding.
3. Unencrypted volume: `MEDIUM`.
4. Encryption-by-default disabled: account-level `MEDIUM`.
5. API failure: a meaningful runtime error rather than an unexplained exit.

---

## 14. Safe Live Security-Group Demonstration

Prefer a dedicated temporary security group instead of modifying the default
group. Only run these commands after confirming the lab account and receiving
approval.

```bash
VPC_ID=$(aws ec2 describe-vpcs \
  --filters Name=isDefault,Values=true \
  --query 'Vpcs[0].VpcId' --output text --region "$REGION")

SG_ID=$(aws ec2 create-security-group \
  --group-name "cybr352-temp-$RANDOM" \
  --description "Temporary CYBR 352 scanner test" \
  --vpc-id "$VPC_ID" --region "$REGION" \
  --query 'GroupId' --output text)

aws ec2 authorize-security-group-ingress \
  --group-id "$SG_ID" --protocol tcp --port 22 \
  --cidr 0.0.0.0/0 --region "$REGION"
```

Run the scanner and preserve the `HIGH` finding. Then clean up:

```bash
aws ec2 revoke-security-group-ingress \
  --group-id "$SG_ID" --protocol tcp --port 22 \
  --cidr 0.0.0.0/0 --region "$REGION"

aws ec2 delete-security-group --group-id "$SG_ID" --region "$REGION"
```

Verify it is gone:

```bash
aws ec2 describe-security-groups \
  --group-ids "$SG_ID" --region "$REGION"
```

That verification should return a not-found error.

---

## 15. Safe Live EBS Demonstration

First record the original default setting:

```bash
aws ec2 get-ebs-encryption-by-default --region "$REGION"
```

If encryption by default is already disabled, create a tiny unencrypted lab
volume:

```bash
AZ=$(aws ec2 describe-availability-zones --region "$REGION" \
  --query 'AvailabilityZones[0].ZoneName' --output text)

VOLUME_ID=$(aws ec2 create-volume \
  --availability-zone "$AZ" --size 1 --volume-type gp3 \
  --region "$REGION" --query 'VolumeId' --output text)
```

Wait until it is available, run the scanner, collect the finding, and delete
it:

```bash
aws ec2 wait volume-available --volume-ids "$VOLUME_ID" --region "$REGION"
aws ec2 delete-volume --volume-id "$VOLUME_ID" --region "$REGION"
aws ec2 wait volume-deleted --volume-ids "$VOLUME_ID" --region "$REGION"
```

If encryption by default is enabled, do not disable it casually. Discuss with
the team first. The safer choices are:

1. Demonstrate the clean live path and test the unencrypted JSON path with a
   controlled fixture; or
2. If a real finding is mandatory and the lab permits it, record the original
   state, temporarily disable encryption-by-default, create the test volume,
   immediately restore encryption-by-default, and verify restoration.

Never change this setting outside the Academy lab. Never leave the setting
disabled after testing.

---

## 16. Handoff to Member 1

Supply all of the following:

- The security-group and EBS functions or a focused Git commit/patch.
- Kali Linux `bash -n` and `shellcheck` results.
- A test matrix with expected and observed severities.
- Real terminal output with account identifiers redacted if necessary.
- README-ready explanations of public CIDRs, severity classification, EBS
  volume encryption, and encryption-by-default.
- Confirmation that the temporary security group, ingress rule, and EBS volume
  were removed.
- Confirmation that the original EBS default-encryption setting was preserved
  or restored.
- Confirmation that the final live output came from the Bash scanner running
  in Kali, not from executing the script with Zsh.
- Any permissions or lab limitations encountered.

---

## 17. Final Knowledge Review

Before handoff, Member 3 should be able to answer:

1. Why do `0.0.0.0/0` and `::/0` represent public exposure?
2. Why is port 22 ranked more severely than port 443?
3. Why must a port-range rule be checked for inclusion rather than exact
   equality?
4. What does protocol `-1` mean in a security group?
5. Why is `.Encrypted == false` different from `.Encrypted == "false"` in
   `jq`?
6. What does encryption-by-default protect, and what does it not change?
7. How would you migrate data from an unencrypted EBS volume to encrypted
   storage?

