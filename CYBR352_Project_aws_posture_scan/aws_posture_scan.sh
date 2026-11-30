#!/bin/bash
set -euo pipefail
# -e           stop on any unhandled error
# -u           an unset variable is an error (catches typos)
# -o pipefail  a pipeline fails if any command in it fails
#
# aws_posture_scan.sh - AWS Cloud Security Posture Scanner (CYBR 352)
# Audits S3 buckets, security groups and EBS volumes in one region and
# prints a risk-ranked report. Read-only: it never changes anything in AWS.
#
# Team:  Vireakpanha CHAMROEUN, 2024033 (Member 1: framework, preflight, report)
#        Narithtithya PANG, 2024075 (Member 2: S3 checks)
#        Kimhorng PRAK, 2024027 (Member 3: security-group and EBS checks)
# Usage: ./aws_posture_scan.sh [-h] [-r REGION] [--json]
# Exit:  0 = no findings, 1 = findings present, 2 = usage/dependency/credential error

# ---- Globals -----------------------------------------------------------
# Region: AWS_REGION, then AWS_DEFAULT_REGION, then us-east-1.
# main() lets -r/--region override it. Never type a region anywhere else.
REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
JSON_OUTPUT=false                        # set to true by --json
FINDINGS_FILE=""                         # temp file, created in main()
RUN_ID="$(date +%F_%H%M%S)"              # one timestamp for this run's files
REPORT_FILE="posture_report_${RUN_ID}.log"
JSON_FILE="posture_report_${RUN_ID}.json"
SCAN_TIME="$(date '+%F %T %Z')"
# Severity counts, filled in by generate_report
COUNT_CRITICAL=0; COUNT_HIGH=0; COUNT_MEDIUM=0; COUNT_LOW=0; COUNT_INFO=0

# ---- Logging -----------------------------------------------------------
# Info goes to stdout. Warnings and errors go to stderr (>&2), so the
# report on stdout can be piped or saved without error text mixed in.
log_info()  { printf '[INFO]  %s\n' "$*"; }
log_warn()  { printf '[WARN]  %s\n' "$*" >&2; }
log_error() { printf '[ERROR] %s\n' "$*" >&2; }

# check_deps: make sure every required tool is installed. Exit 2 if not.
check_deps() {
    local tool missing=0
    for tool in aws jq; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            log_error "Required tool not found: $tool"
            missing=1
        fi
    done
    if [[ "$missing" -eq 1 ]]; then
        log_error "Install with: sudo apt update && sudo apt install -y awscli jq"
        exit 2
    fi
}

# preflight: check the region format and that the AWS credentials work.
# Exits 2 with a message that tells the user how to fix it.
preflight() {
    if [[ ! "$REGION" =~ ^[a-z]{2}(-[a-z]+)+-[0-9]+$ ]]; then
        log_error "Invalid region '$REGION'. Expected something like us-east-1."
        exit 2
    fi

    # 'if !' keeps set -e from killing the script: the failure becomes our branch
    if ! aws sts get-caller-identity --region "$REGION" >/dev/null 2>&1; then
        log_error "AWS credentials are missing or expired."
        log_error "Fix: Start Lab > AWS Details > AWS CLI, then export AWS_ACCESS_KEY_ID,"
        log_error "AWS_SECRET_ACCESS_KEY and AWS_SESSION_TOKEN again in this terminal."
        exit 2
    fi
    log_info "preflight OK: credentials valid, region $REGION"
}

# ---- Findings ----------------------------------------------------------
# add_finding SEVERITY RESOURCE ISSUE RECOMMENDATION
# Every check reports through this one function, so the report stays uniform.
# One finding = one tab-separated line in $FINDINGS_FILE.
add_finding() {
    if [[ $# -ne 4 ]]; then
        log_error "add_finding needs 4 arguments, got $#"
        exit 2
    fi
    local severity="$1" resource="$2" issue="$3" recommendation="$4"
    case "$severity" in
        CRITICAL|HIGH|MEDIUM|LOW|INFO) ;;
        *) log_error "add_finding: unknown severity '$severity'"; exit 2 ;;
    esac
    # Tabs separate the columns, so turn any tab inside the text into a space
    printf '%s\t%s\t%s\t%s\n' "$severity" "${resource//$'\t'/ }" \
        "${issue//$'\t'/ }" "${recommendation//$'\t'/ }" >> "$FINDINGS_FILE"
}

# ---- S3 (Tithya) -------------------------------------------------------
# check_s3: list every bucket and run the five S3 checks on each one.
# Returns 0 when the check ran (with or without findings), 2 if it could not run.
check_s3() {
    log_info "Checking S3 buckets..."
    local bucket_output bucket
    local -a buckets=()

    # Could not list = a runtime problem (return 2), not a security finding
    if ! bucket_output=$(aws s3api list-buckets --query 'Buckets[].Name' --output text); then
        log_error "Unable to list S3 buckets"
        return 2
    fi

    if [[ -z "$bucket_output" || "$bucket_output" == "None" ]]; then
        log_info "No S3 buckets found"
        return 0
    fi

    # Bucket names never contain spaces, so splitting into an array is safe
    read -r -a buckets <<< "$bucket_output"

    for bucket in "${buckets[@]}"; do
        log_info "Inspecting S3 bucket: $bucket"
        # Checkpoints 3-7 write these helpers. Until one exists, put # in front of its line.
        s3_check_public_access_block "$bucket" || return 2
        s3_check_policy_status "$bucket"       || return 2
        s3_check_acl "$bucket"                 || return 2
        s3_check_encryption "$bucket"          || return 2
        s3_check_versioning "$bucket"          || return 2
    done
}

# s3_check_public_access_block BUCKET
# HIGH if Block Public Access is missing or any of its four flags is false.
# Missing BPA = no guardrail against a future policy or ACL mistake.
s3_check_public_access_block() {
    local bucket="$1" block_json

    # This call FAILS when no configuration exists. That failure IS the finding,
    # so it sits inside 'if !'; otherwise set -e would stop the whole scan.
    if ! block_json=$(aws s3api get-public-access-block --bucket "$bucket" 2>/dev/null); then
        add_finding "HIGH" "$bucket" \
            "S3 Block Public Access configuration is absent" \
            "Enable all four S3 Block Public Access settings"
        return 0
    fi

    # jq -e exits 1 when the result is false, so the JSON test can drive 'if'
    if ! jq -e '.PublicAccessBlockConfiguration
               | [.BlockPublicAcls, .IgnorePublicAcls, .BlockPublicPolicy, .RestrictPublicBuckets]
               | all(. == true)' >/dev/null <<< "$block_json"; then
        add_finding "HIGH" "$bucket" \
            "S3 Block Public Access configuration is incomplete" \
            "Set all four S3 Block Public Access settings to true"
    fi
}

# s3_check_policy_status BUCKET
# CRITICAL if the bucket policy makes the bucket public.
s3_check_policy_status() {
    local bucket="$1" policy_json err_file err

    err_file="$(mktemp)"
    if policy_json=$(aws s3api get-bucket-policy-status --bucket "$bucket" 2>"$err_file"); then
        rm -f "$err_file"
        if jq -e '.PolicyStatus.IsPublic == true' >/dev/null <<< "$policy_json"; then
            add_finding "CRITICAL" "$bucket" \
                "S3 bucket policy allows public access" \
                "Remove public policy statements and enable Block Public Access"
        fi
        return 0
    fi

    err="$(<"$err_file")"
    rm -f "$err_file"
    # No policy at all is normal: nothing in a policy can make the bucket public
    if [[ "$err" == *NoSuchBucketPolicy* ]]; then
        return 0
    fi
    # Anything else (e.g. AccessDenied) means we could not check it.
    # Say so on stderr; never report it as safe.
    log_warn "Could not assess the bucket policy of $bucket: ${err##*: }"
}

# s3_check_acl BUCKET
# CRITICAL for a grant to AllUsers (anyone on the internet),
# HIGH for a grant to AuthenticatedUsers (anyone with any AWS account).
s3_check_acl() {
    local bucket="$1" acl_json grant
    local -a public_grants=()

    if ! acl_json=$(aws s3api get-bucket-acl --bucket "$bucket"); then
        log_error "Unable to read the ACL of S3 bucket: $bucket"
        return 2
    fi

    # Pull out only the grantee URIs that mean "public"; never grep raw JSON
    mapfile -t public_grants < <(
        jq -r '.Grants[]?
               | .Grantee.URI? // empty
               | select(test("AllUsers$|AuthenticatedUsers$"))' <<< "$acl_json"
    )

    for grant in "${public_grants[@]}"; do
        if [[ "$grant" == */AllUsers ]]; then
            add_finding "CRITICAL" "$bucket" \
                "S3 ACL grants access to everyone (AllUsers)" \
                "Remove the AllUsers ACL grant and enable Block Public Access"
        elif [[ "$grant" == */AuthenticatedUsers ]]; then
            add_finding "HIGH" "$bucket" \
                "S3 ACL grants access to any AWS account (AuthenticatedUsers)" \
                "Remove the AuthenticatedUsers ACL grant"
        fi
    done
}

# s3_check_encryption BUCKET
# MEDIUM if the bucket has no explicit default-encryption configuration.
s3_check_encryption() {
    local bucket="$1" encryption_json

    # Fails with ServerSideEncryptionConfigurationNotFoundError when nothing is
    # configured. That failure is the finding, so it must sit inside 'if !'.
    if ! encryption_json=$(aws s3api get-bucket-encryption --bucket "$bucket" 2>/dev/null); then
        add_finding "MEDIUM" "$bucket" \
            "S3 bucket has no explicit encryption configuration" \
            "Configure default bucket encryption with SSE-S3 or SSE-KMS"
        return 0
    fi

    if ! jq -e '.ServerSideEncryptionConfiguration.Rules
               | type == "array" and length > 0' >/dev/null <<< "$encryption_json"; then
        add_finding "MEDIUM" "$bucket" \
            "S3 encryption configuration could not be validated" \
            "Review and configure default bucket encryption"
    fi
}

# s3_check_versioning BUCKET
# LOW if versioning is not Enabled (never enabled, or Suspended).
s3_check_versioning() {
    local bucket="$1" versioning_json status

    if ! versioning_json=$(aws s3api get-bucket-versioning --bucket "$bucket"); then
        log_error "Unable to read versioning for S3 bucket: $bucket"
        return 2
    fi

    # A never-versioned bucket has no Status field. AWS CLI v2 then prints
    # nothing at all (not even {}), so jq prints nothing: default to Disabled.
    status=$(jq -r '.Status // "Disabled"' <<< "$versioning_json")
    status="${status:-Disabled}"

    if [[ "$status" != "Enabled" ]]; then
        add_finding "LOW" "$bucket" \
            "S3 bucket versioning is not enabled (status: $status)" \
            "Enable versioning to recover from overwrites and deletions"
    fi
}

# ---- Security groups (Kimhorng) ----------------------------------------
# sg_port_in_range TARGET FROM TO
# Success (0) when TARGET is inside FROM-TO. A rule for 1-100 exposes port 22
# even though FromPort is 1, so test inclusion, not equality.
sg_port_in_range() {
    local target_port="$1" from_port="$2" to_port="$3"

    # "all" (protocol -1) or ICMP's -1 are not numbers: handled elsewhere
    [[ "$from_port" =~ ^[0-9]+$ ]] || return 1
    [[ "$to_port" =~ ^[0-9]+$ ]] || return 1

    (( from_port <= target_port && target_port <= to_port ))
}

# sg_classify_severity PROTOCOL FROM TO  -> prints CRITICAL/HIGH/MEDIUM/INFO
# Order matters: a range that contains SSH must be HIGH before we ever ask
# whether it also contains port 80.
sg_classify_severity() {
    local protocol="$1" from_port="$2" to_port="$3" sensitive_port

    if [[ "$protocol" == "-1" ]]; then            # all protocols, all ports
        printf '%s\n' "CRITICAL"
        return 0
    fi

    if [[ "$from_port" =~ ^[0-9]+$ && "$to_port" =~ ^[0-9]+$ ]] \
        && (( from_port == 0 && to_port == 65535 )); then
        printf '%s\n' "CRITICAL"                  # every port
        return 0
    fi

    # SSH, RDP, MySQL, PostgreSQL, SQL Server, MongoDB
    for sensitive_port in 22 3389 3306 5432 1433 27017; do
        if sg_port_in_range "$sensitive_port" "$from_port" "$to_port"; then
            printf '%s\n' "HIGH"
            return 0
        fi
    done

    if [[ "$from_port" == "$to_port" ]] \
        && [[ "$from_port" == "80" || "$from_port" == "443" ]]; then
        printf '%s\n' "INFO"                      # a public website is normal
        return 0
    fi

    printf '%s\n' "MEDIUM"
}

# sg_describe_exposure PROTOCOL FROM TO -> "tcp port 22", "tcp ports 1-100", "all traffic"
sg_describe_exposure() {
    if [[ "$1" == "-1" ]]; then
        printf 'all traffic'
    elif [[ "$2" == "$3" ]]; then
        printf '%s port %s' "$1" "$2"
    else
        printf '%s ports %s-%s' "$1" "$2" "$3"
    fi
}

# sg_recommendation SEVERITY FROM TO -> a fix that fits the exposed service
sg_recommendation() {
    local severity="$1" from_port="$2" to_port="$3" port

    if [[ "$severity" == "CRITICAL" ]]; then
        printf 'Replace the allow-all rule with least-privilege protocol and port rules'
        return 0
    fi
    for port in 22 3389; do
        if sg_port_in_range "$port" "$from_port" "$to_port"; then
            printf 'Restrict SSH/RDP to a known admin IP or use SSM Session Manager'
            return 0
        fi
    done
    for port in 3306 5432 1433 27017; do
        if sg_port_in_range "$port" "$from_port" "$to_port"; then
            printf 'Allow database ports only from the app security group or a private subnet'
            return 0
        fi
    done
    if [[ "$severity" == "INFO" ]]; then
        printf 'Confirm this public web listener is intended and protected (TLS, WAF)'
        return 0
    fi
    printf 'Restrict the source CIDR and open only the ports the service needs'
}

# check_security_groups: flag every inbound rule open to 0.0.0.0/0 or ::/0.
# Returns 0 when the check ran, 2 if it could not run.
check_security_groups() {
    log_info "Checking security groups in $REGION..."
    local groups_json rule group_id group_name protocol from_port to_port cidr
    local severity issue recommendation
    local -a exposed_rules=()

    # One API call, then parse locally
    if ! groups_json=$(aws ec2 describe-security-groups --region "$REGION" --output json); then
        log_error "Unable to describe security groups in $REGION"
        return 2
    fi

    # Validate first: a jq error inside < <(...) below would be silent and an
    # empty array would look like a clean account
    if ! jq -e '.SecurityGroups | type == "array"' >/dev/null <<< "$groups_json"; then
        log_error "Unexpected security-group response from AWS"
        return 2
    fi

    # One tab-separated row per world-open rule (IPv4 and IPv6)
    mapfile -t exposed_rules < <(
        jq -r '
          .SecurityGroups[] as $sg
          | $sg.IpPermissions[]? as $p
          | ([$p.IpRanges[]?.CidrIp | select(. == "0.0.0.0/0")]
             + [$p.Ipv6Ranges[]?.CidrIpv6 | select(. == "::/0")])[] as $cidr
          | [$sg.GroupId, ($sg.GroupName // "unnamed"), ($p.IpProtocol // "-1"),
             ($p.FromPort // "all"), ($p.ToPort // "all"), $cidr]
          | @tsv' <<< "$groups_json"
    )

    if (( ${#exposed_rules[@]} == 0 )); then
        log_info "No inbound rules open to the internet"
        return 0
    fi

    for rule in "${exposed_rules[@]}"; do
        IFS=$'\t' read -r group_id group_name protocol from_port to_port cidr <<< "$rule"
        severity="$(sg_classify_severity "$protocol" "$from_port" "$to_port")"
        issue="Inbound $(sg_describe_exposure "$protocol" "$from_port" "$to_port") open to $cidr"
        recommendation="$(sg_recommendation "$severity" "$from_port" "$to_port")"
        add_finding "$severity" "$group_id ($group_name)" "$issue" "$recommendation"
    done
}

# ---- EBS (Kimhorng) ----------------------------------------------------
# check_ebs: flag every unencrypted volume, then the account default.
# Returns 0 when the check ran, 2 if it could not run.
check_ebs() {
    log_info "Checking EBS encryption in $REGION..."
    local volumes_json row volume_id state availability_zone
    local -a unencrypted_volumes=()

    if ! volumes_json=$(aws ec2 describe-volumes --region "$REGION" --output json); then
        log_error "Unable to describe EBS volumes in $REGION"
        return 2
    fi

    if ! jq -e '.Volumes | type == "array"' >/dev/null <<< "$volumes_json"; then
        log_error "Unexpected EBS response from AWS"
        return 2
    fi

    # Encrypted is a JSON Boolean: compare with false, never with the string "false"
    mapfile -t unencrypted_volumes < <(
        jq -r '.Volumes[]
               | select(.Encrypted == false)
               | [.VolumeId, (.State // "unknown"), (.AvailabilityZone // "unknown")]
               | @tsv' <<< "$volumes_json"
    )

    for row in "${unencrypted_volumes[@]}"; do
        IFS=$'\t' read -r volume_id state availability_zone <<< "$row"
        add_finding "MEDIUM" "$volume_id" \
            "EBS volume is not encrypted at rest (state: $state, AZ: $availability_zone)" \
            "Snapshot it, copy the snapshot with encryption on, and replace the volume"
    done

    ebs_check_encryption_default || return 2
}

# ebs_check_encryption_default
# MEDIUM if new volumes in this region are not encrypted automatically.
# Preventive only: it does not encrypt volumes that already exist.
ebs_check_encryption_default() {
    local default_json

    if ! default_json=$(aws ec2 get-ebs-encryption-by-default --region "$REGION"); then
        log_error "Unable to read EBS encryption-by-default in $REGION"
        return 2
    fi

    if ! jq -e '.EbsEncryptionByDefault == true' >/dev/null <<< "$default_json"; then
        add_finding "MEDIUM" "account/$REGION" \
            "EBS encryption by default is disabled" \
            "Enable EBS encryption by default so new volumes are always encrypted"
    fi
}

# ---- Report ------------------------------------------------------------
# sev_color SEVERITY: print the terminal color code for one severity.
sev_color() {
    case "$1" in
        CRITICAL|HIGH) printf '\033[1;31m' ;;   # red
        MEDIUM)        printf '\033[1;33m' ;;   # yellow
        LOW)           printf '\033[1;34m' ;;   # blue
        INFO)          printf '\033[1;32m' ;;   # green
    esac
}

# print_report MODE: print the whole report. MODE is "color" for a terminal
# or "plain" for the log file (no escape codes in a saved file).
print_report() {
    local mode="$1" sev color="" reset="" verdict vcolor=""
    local severity resource issue recommendation

    printf '\n=========== AWS Security Posture Report ===========\n'
    printf 'Region: %s    Scanned: %s\n' "$REGION" "$SCAN_TIME"
    printf 'CRITICAL:%d  HIGH:%d  MEDIUM:%d  LOW:%d  INFO:%d\n\n' \
        "$COUNT_CRITICAL" "$COUNT_HIGH" "$COUNT_MEDIUM" "$COUNT_LOW" "$COUNT_INFO"

    # Highest risk first: one pass over the findings file per severity
    for sev in CRITICAL HIGH MEDIUM LOW INFO; do
        if [[ "$mode" == "color" ]]; then
            color="$(sev_color "$sev")"
            reset=$'\033[0m'
        fi
        while IFS=$'\t' read -r severity resource issue recommendation; do
            if [[ "$severity" != "$sev" ]]; then
                continue
            fi
            printf '%s%-8s%s  %s\n' "$color" "$severity" "$reset" "$resource"
            printf '          Issue: %s\n' "$issue"
            printf '          Fix:   %s\n' "$recommendation"
        done < "$FINDINGS_FILE"
    done

    # Verdict: red when findings are present, green when clean (CLAUDE.md colors)
    if (( COUNT_CRITICAL + COUNT_HIGH + COUNT_MEDIUM + COUNT_LOW + COUNT_INFO > 0 )); then
        verdict="FINDINGS PRESENT - review the items above"
        if [[ "$mode" == "color" ]]; then vcolor="$(sev_color HIGH)"; fi
    else
        verdict="CLEAN - no findings"
        if [[ "$mode" == "color" ]]; then vcolor="$(sev_color INFO)"; fi
    fi
    printf '\nVerdict: %s%s%s\n' "$vcolor" "$verdict" "$reset"
}

# generate_report: count findings, print the report, save the .log (and the
# .json with --json). Returns 0 = no findings, 1 = findings present.
generate_report() {
    local severity

    # Count with x=$((x + 1)). Never ((x++)): it returns status 1 when x is 0,
    # and set -e would stop the script.
    while IFS=$'\t' read -r severity _; do
        case "$severity" in
            CRITICAL) COUNT_CRITICAL=$((COUNT_CRITICAL + 1)) ;;
            HIGH)     COUNT_HIGH=$((COUNT_HIGH + 1)) ;;
            MEDIUM)   COUNT_MEDIUM=$((COUNT_MEDIUM + 1)) ;;
            LOW)      COUNT_LOW=$((COUNT_LOW + 1)) ;;
            INFO)     COUNT_INFO=$((COUNT_INFO + 1)) ;;
        esac
    done < "$FINDINGS_FILE"

    # Colors only when stdout is a terminal, so a redirected run stays plain
    if [[ -t 1 ]]; then
        print_report color
    else
        print_report plain
    fi
    print_report plain > "$REPORT_FILE"
    log_info "Report saved to $REPORT_FILE"

    if [[ "$JSON_OUTPUT" == true ]]; then
        write_json_report            # added on Day 2
    fi

    # Rubric: 0 = no findings, 1 = findings present (any severity, INFO included)
    if (( COUNT_CRITICAL + COUNT_HIGH + COUNT_MEDIUM + COUNT_LOW + COUNT_INFO > 0 )); then
        return 1
    fi
    return 0
}

# write_json_report: turn the findings file into JSON with jq.
# jq escapes quotes and special characters; never build JSON with printf.
write_json_report() {
    jq -R -s \
        --arg region "$REGION" \
        --arg scanned_at "$SCAN_TIME" '
        split("\n")
        | map(select(length > 0) | split("\t")
              | {severity: .[0], resource: .[1], issue: .[2], recommendation: .[3]})
        | {
            region: $region,
            scanned_at: $scanned_at,
            counts: (reduce .[] as $f
                      ({CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0};
                       .[$f.severity] += 1)),
            findings: .
          }' "$FINDINGS_FILE" > "$JSON_FILE"
    log_info "JSON report saved to $JSON_FILE"
}

# ---- Usage and main ----------------------------------------------------
# usage: print help. Shown by -h/--help (stdout) and after a bad flag (stderr).
usage() {
    cat <<EOF
Usage: $(basename "$0") [options]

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
EOF
}

main() {
    # 1. Flags first, so --help works even without credentials or tools
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -h|--help)
                usage
                exit 0
                ;;
            -r|--region)
                # ${2:-} is safe under set -u when nothing follows the flag
                if [[ -z "${2:-}" || "${2:-}" == -* ]]; then
                    log_error "$1 needs a value, for example: $1 us-east-1"
                    usage >&2
                    exit 2
                fi
                REGION="$2"
                shift 2
                ;;
            --json)
                JSON_OUTPUT=true
                shift
                ;;
            *)
                log_error "Unknown option: $1"
                usage >&2
                exit 2
                ;;
        esac
    done

    # Every aws call below uses this region and JSON output, whatever
    # ~/.aws/config says: S3 calls take no --region flag, and jq needs JSON.
    # AWS_PAGER="" stops the AWS CLI from ever opening a pager.
    export AWS_REGION="$REGION" AWS_DEFAULT_REGION="$REGION" AWS_DEFAULT_OUTPUT=json AWS_PAGER=""

    # 2. Preflight: exit 2 if the scan cannot run
    check_deps
    preflight

    # 3. Private temp file for findings, deleted however the script ends
    FINDINGS_FILE="$(mktemp)"
    trap 'rm -f "$FINDINGS_FILE"' EXIT

    # 4. The three sections. Each returns 2 only when it could not run at all.
    #    Calling a function with || turns set -e off inside it, which is why
    #    every check handles its own failures with 'if !'.
    check_s3              || { log_error "S3 check could not run";             exit 2; }
    check_security_groups || { log_error "Security-group check could not run"; exit 2; }
    check_ebs             || { log_error "EBS check could not run";            exit 2; }

    # 5. The report decides the exit code: 0 clean, 1 findings
    local status=0
    generate_report || status=$?
    exit "$status"
}

main "$@"
