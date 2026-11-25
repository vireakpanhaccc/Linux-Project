# CHECKS.md — Security Check Specifications

The technical reference for each section: what it detects, the exact `aws`
command, how to parse the result, the pass/fail rule, and the severity. Confirm
the raw JSON shape by running the command once before writing the parse step.

**Common gotcha (applies to several checks):** with `set -euo pipefail`, an
`aws` call that exits non-zero because a config *doesn't exist* will abort the
script. For those, the error **is** the finding — capture it:
```bash
if ! out=$(aws ... 2>/dev/null); then
    add_finding "MEDIUM" "$resource" "..." "..."
else
    # inspect $out with jq
fi
```

---

## Preflight (runs first, every time)

| Step | Command | Fail action |
|------|---------|-------------|
| CLI present | `command -v aws` | stderr msg, `exit 2` |
| jq present | `command -v jq` | stderr msg, `exit 2` |
| Creds valid | `aws sts get-caller-identity` | "credentials missing/expired — refresh from the lab AWS Details panel", `exit 2` |
| Region | `${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}` | default `us-east-1` |

Credential failure is the most common real error in the sandbox (the session
token expires). Make its message actionable.

---

## Section 1 — S3 Exposure

**Enumerate buckets**
```bash
aws s3api list-buckets --query 'Buckets[].Name' --output text
```
Loop over each name. Run these three sub-checks per bucket.

### 1a. Public access  — severity: CRITICAL/HIGH
```bash
aws s3api get-public-access-block --bucket "$b"
aws s3api get-bucket-policy-status --bucket "$b"   # .PolicyStatus.IsPublic
aws s3api get-bucket-acl --bucket "$b"             # grantee AllUsers / AuthenticatedUsers
```
- `get-public-access-block` **errors** (`NoSuchPublicAccessBlockConfiguration`)
  when no block is set → treat as **not protected** → finding. If it returns,
  check that all four flags are `true`; any `false` is a finding.
- `get-bucket-policy-status` → `.PolicyStatus.IsPublic == true` → **CRITICAL**.
- `get-bucket-acl` → any grant to
  `http://acs.amazonaws.com/groups/global/AllUsers` (public) = **CRITICAL**;
  `.../AuthenticatedUsers` (any AWS user) = **HIGH**.
- jq example for the ACL:
  ```bash
  aws s3api get-bucket-acl --bucket "$b" \
    | jq -r '.Grants[] | select(.Grantee.URI? | test("AllUsers|AuthenticatedUsers")) | .Grantee.URI'
  ```

### 1b. Encryption at rest  — severity: MEDIUM
```bash
aws s3api get-bucket-encryption --bucket "$b"
```
- Errors (`ServerSideEncryptionConfigurationNotFoundError`) when no explicit
  SSE config → finding (MEDIUM).
- Note in your README: S3 applies SSE-S3 by default now, so this check targets
  *explicit* encryption configuration — still valid, and worth stating you know
  the nuance.

### 1c. Versioning  — severity: LOW
```bash
aws s3api get-bucket-versioning --bucket "$b"   # .Status
```
- `.Status != "Enabled"` (absent or `Suspended`) → finding (LOW): no protection
  against overwrite/delete.

---

## Section 2 — Security-Group Exposure

**Pull all groups (one call)**
```bash
aws ec2 describe-security-groups --region "$REGION" \
  --query 'SecurityGroups[].{ID:GroupId,Name:GroupName,Perms:IpPermissions}' \
  --output json
```

**Logic:** for each group, for each inbound permission, flag it if any source is
the whole internet:
- IPv4: `.IpRanges[].CidrIp == "0.0.0.0/0"`
- IPv6: `.Ipv6Ranges[].CidrIpv6 == "::/0"`

**jq to list offending (group, port, cidr) tuples:**
```bash
aws ec2 describe-security-groups --region "$REGION" --output json \
| jq -r '
  .SecurityGroups[] as $sg
  | $sg.IpPermissions[]
  | select((.IpRanges[]?.CidrIp=="0.0.0.0/0") or (.Ipv6Ranges[]?.CidrIpv6=="::/0"))
  | "\($sg.GroupId)\t\(.FromPort // "all")\t\(.ToPort // "all")\t\(.IpProtocol)"'
```

**Severity by what's exposed:**
| Exposed to 0.0.0.0/0 | Severity |
|----------------------|----------|
| `IpProtocol == "-1"` (all traffic / all ports) | CRITICAL |
| Port 22 (SSH) or 3389 (RDP) | HIGH |
| DB ports 3306 / 5432 / 1433 / 27017 | HIGH |
| Port 80 / 443 (web) | INFO (normal — report, don't alarm) |
| Anything else | MEDIUM |

Note: `FromPort`/`ToPort` are absent when protocol is `-1`; handle that (the
`// "all"` in the jq above does this). A range like `FromPort=0,ToPort=65535`
also means all ports.

---

## Section 3 — EBS Encryption

**List volumes**
```bash
aws ec2 describe-volumes --region "$REGION" \
  --query 'Volumes[].{ID:VolumeId,Enc:Encrypted,State:State,AZ:AvailabilityZone}' \
  --output json
```
- Flag any `Enc == false` → **MEDIUM** (data at rest stored in plaintext).
- jq:
  ```bash
  ... | jq -r '.[] | select(.Enc==false) | .ID'
  ```

**Optional account-level check (nice touch) — MEDIUM**
```bash
aws ec2 get-ebs-encryption-by-default --region "$REGION"   # .EbsEncryptionByDefault
```
- `false` → one finding: new volumes won't be encrypted automatically.

---

## Finding record format

Every check funnels through `add_finding`. Keep columns consistent so the report
and optional JSON are trivial to generate:

```
SEVERITY <tab> RESOURCE <tab> ISSUE <tab> RECOMMENDATION
```
Example rows:
```
CRITICAL  my-bucket            Bucket is publicly readable         Enable Block Public Access; remove AllUsers grant
HIGH      sg-03d81bd5f468cec2d  Port 22 open to 0.0.0.0/0           Restrict SSH to known admin IPs
MEDIUM    vol-0a1b2c3d          Volume is not encrypted at rest     Recreate from an encrypted snapshot
LOW       my-bucket            Versioning not enabled              Enable versioning for recovery
```

---

## Quick verification matrix (run these to prove each path)

| To prove... | Do this |
|-------------|---------|
| S3 public finding | create a bucket, remove its public-access-block, rerun |
| S3 encryption finding | create a bucket (don't add SSE config), rerun |
| SG finding | `authorize-security-group-ingress ... --port 22 --cidr 0.0.0.0/0`, rerun, then revoke |
| EBS finding | `create-volume --size 1` (unencrypted), rerun, then delete |
| Clean pass | run against the empty account before creating test resources |
| Error path | unset creds, rerun → expect exit 2 |

Exact create/cleanup commands are in **SETUP.md**.
