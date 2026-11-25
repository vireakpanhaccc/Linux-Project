# SETUP.md — Environment & Sandbox Operations

How to install the tools, load the sandbox credentials each session, create the
insecure test resources that generate findings, and clean them up.

---

## 1. Install dependencies

```bash
sudo apt update && sudo apt install -y awscli jq
aws --version    # expect aws-cli/2.x
jq --version
```
If the lab terminal is **AWS CloudShell**, `aws` and `jq` are already there —
nothing to install.

---

## 2. Load sandbox credentials (every session!)

The Academy sandbox gives **temporary** credentials that **change each time you
Start Lab**. There are three parts — the session token is the one normal
accounts don't have. Forget it and every call fails.

1. In the lab, open **AWS Details** (top of the lab page) → show **AWS CLI**.
2. Copy the block and either paste into `~/.aws/credentials`:
   ```ini
   [default]
   aws_access_key_id=ASIA...
   aws_secret_access_key=...
   aws_session_token=...
   ```
   …or export them in the shell:
   ```bash
   export AWS_ACCESS_KEY_ID=ASIA...
   export AWS_SECRET_ACCESS_KEY=...
   export AWS_SESSION_TOKEN=...
   export AWS_DEFAULT_REGION=us-east-1
   ```
3. Verify:
   ```bash
   aws sts get-caller-identity
   ```
   You should see the `voclabs` assumed-role ARN. If you get
   `ExpiredToken`/`InvalidClientTokenId` mid-work, the session lapsed — repeat
   this step with fresh values.

> **README tip:** document this as "export these three each session," not
> "configure once." It's an honest, real-world operational detail graders like.

---

## 3. Create insecure test resources (for the demo)

The account starts empty, so a correct scan finds nothing. Create a few
deliberately-weak resources **by hand**, screenshot the findings, then clean up.
Keep everything tiny and short-lived to protect the lab budget.

### 3a. Public / unencrypted S3 bucket
```bash
# Bucket names are globally unique — add random digits
BUCKET="cybr352-test-$RANDOM$RANDOM"
aws s3api create-bucket --bucket "$BUCKET" --region us-east-1
# Leave it WITHOUT a public-access-block and WITHOUT encryption config
# so checks 1a and 1b both fire. (Don't paste a bucket policy — not needed.)
echo "created $BUCKET"
```
If the sandbox lets you, you can also remove any default block to be explicit:
```bash
aws s3api delete-public-access-block --bucket "$BUCKET" 2>/dev/null || true
```

### 3b. Security group open to the world
Use your existing default SG id (`sg-03d81bd5f468cec2d`) or create one.
```bash
SG=sg-03d81bd5f468cec2d
aws ec2 authorize-security-group-ingress \
  --group-id "$SG" --protocol tcp --port 22 --cidr 0.0.0.0/0
```
Rerun the scanner (expect a HIGH), screenshot, then **revoke immediately**:
```bash
aws ec2 revoke-security-group-ingress \
  --group-id "$SG" --protocol tcp --port 22 --cidr 0.0.0.0/0
```

### 3c. Unencrypted EBS volume
```bash
# pick a valid AZ in your region
AZ=$(aws ec2 describe-availability-zones \
      --query 'AvailabilityZones[0].ZoneName' --output text)
aws ec2 create-volume --availability-zone "$AZ" --size 1 --volume-type gp3
# (omit --encrypted so it is created unencrypted — unless EBS
#  encryption-by-default is ON for the account, in which case flip
#  it off first with: aws ec2 disable-ebs-encryption-by-default)
```

---

## 4. Clean up (do this after screenshots — protects your budget)

```bash
# S3
aws s3 rb "s3://$BUCKET" --force

# EBS  (volume must be 'available', not attached)
aws ec2 delete-volume --volume-id vol-XXXXXXXX

# SG rule (if not already revoked)
aws ec2 revoke-security-group-ingress \
  --group-id "$SG" --protocol tcp --port 22 --cidr 0.0.0.0/0
```
Also **stop/terminate any EC2 instances** before the session ends — the lab may
park running instances when the timer hits 0:00 and it eats budget.

---

## 5. Sanity commands (paste-and-go)

```bash
aws sts get-caller-identity                              # creds OK?
aws s3api list-buckets --query 'Buckets[].Name'          # S3 readable?
aws ec2 describe-security-groups --query 'SecurityGroups[0].GroupId'  # EC2 readable?
aws ec2 describe-volumes --query 'Volumes[].VolumeId'    # volumes readable?
shellcheck aws_posture_scan.sh                           # static analysis
bash -n aws_posture_scan.sh                              # syntax check
```

---

## Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| `ExpiredToken` / `InvalidClientTokenId` | session token lapsed | reload creds (step 2) |
| `AccessDenied` on IAM user calls | sandbox blocks IAM users | expected — don't build IAM checks |
| `You must specify a region` | region not set | `export AWS_DEFAULT_REGION=us-east-1` |
| script aborts on a bucket with no encryption | `set -e` + expected error | wrap call in `if ! out=$(... 2>/dev/null)` (see CHECKS.md) |
| `create-volume` says encrypted | EBS encryption-by-default is ON | `aws ec2 disable-ebs-encryption-by-default` then recreate |
