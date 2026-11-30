#!/bin/bash
# test_on_kali.sh - test the finished scanner on Kali with one command.
#
# It runs every check from RUBRIC.md, does real scans, and fills README.md
# section 2 (versions) and section 4 (example output) from that REAL output.
# It is not part of the submission: it lives outside the project folder.
#
# Before running:
#   1. Start Lab and load the lab credentials (playbook task E4).
#   2. For findings in the README output, create the test resources first
#      (playbook steps D3-D5). Delete them afterwards (D8-D9).
# Run:  ./test_on_kali.sh
set -uo pipefail          # no -e on purpose: several commands below are EXPECTED to fail

REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$REPO_DIR/CYBR352_Project_aws_posture_scan"
SCANNER="./aws_posture_scan.sh"
# A command prefix that hides every credential source, for the error-case tests
NOCREDS=(env -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN
         AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_CONFIG_FILE=/dev/null)
passed=0
failed=0

pass() { printf '  \033[32mPASS\033[0m  %s\n' "$*"; passed=$((passed + 1)); }
fail() { printf '  \033[31mFAIL\033[0m  %s\n' "$*"; failed=$((failed + 1)); }
note() { printf '  note  %s\n' "$*"; }

# expect_exit WANTED DESCRIPTION COMMAND... : run a command and compare its exit code
expect_exit() {
    local want="$1" desc="$2" got
    shift 2
    "$@" >/dev/null 2>&1
    got=$?
    if [[ "$got" -eq "$want" ]]; then
        pass "$desc (exit $got)"
    else
        fail "$desc: expected exit $want, got $got"
    fi
}

# fill_lines PLACEHOLDER FILE : replace the README line PLACEHOLDER with the file's lines
fill_lines() {
    local placeholder="$1" file="$2"
    if ! grep -qx "$placeholder" README.md; then
        note "$placeholder was already filled; paste new output by hand if you need to refresh it"
        return 0
    fi
    awk -v ph="$placeholder" -v f="$file" '
        $0 == ph { while ((getline line < f) > 0) print line; next }
        { print }' README.md > README.md.tmp && mv README.md.tmp README.md
    pass "README section 4: filled $placeholder with the real output"
}

finish() {
    echo
    printf '== Result: %d passed, %d failed\n' "$passed" "$failed"
    if [[ "$failed" -eq 0 ]]; then
        echo "All automatic checks passed."
        exit 0
    fi
    echo "Fix the FAIL lines above, then run ./test_on_kali.sh again."
    exit 1
}

cd "$PROJECT_DIR" || { echo "Project folder not found: $PROJECT_DIR"; exit 2; }

echo "== 1. Static checks (Code Quality)"
if bash -n "$SCANNER"; then pass "bash -n: syntax OK"; else fail "bash -n found a syntax error"; fi
if command -v shellcheck >/dev/null 2>&1; then
    if shellcheck "$SCANNER"; then pass "shellcheck: no warnings"; else fail "shellcheck: fix the warnings printed above"; fi
else
    fail "shellcheck is not installed: sudo apt install -y shellcheck"
fi
if [[ -x "$SCANNER" ]]; then pass "script is executable"; else fail "run: chmod +x aws_posture_scan.sh"; fi
if grep -nE -e '--region +us-' -e '[0-9]{12}' -e 'arn:aws' -e 'sg-[0-9a-f]{8,}' -e 'vol-[0-9a-f]{8,}' -e '/home/' "$SCANNER"; then
    fail "hardcoded value(s) on the lines above"
else
    pass "no hardcoded account ID, ARN, resource ID, home path or --region value"
fi

echo "== 2. Usage and error handling (Error Handling)"
expect_exit 0 "--help" "$SCANNER" --help
expect_exit 0 "--help works without credentials" "${NOCREDS[@]}" "$SCANNER" --help
expect_exit 2 "unknown option is rejected" "$SCANNER" --bogus
expect_exit 2 "-r without a value is rejected" "$SCANNER" -r
expect_exit 2 "an invalid region is rejected" "$SCANNER" -r not-a-region
expect_exit 2 "missing credentials stop the scan" "${NOCREDS[@]}" "$SCANNER"

echo "== 3. Lab credentials"
if ! arn=$(aws sts get-caller-identity --query Arn --output text 2>/dev/null); then
    fail "AWS credentials are not loaded or have expired. Do playbook task E4, then run this again."
    finish
fi
if [[ "$arn" == *assumed-role/voclabs* ]]; then
    pass "lab credentials work (voclabs role)"
else
    note "credentials work, but this is not the AWS Academy voclabs role. Make sure this is the lab account."
    pass "credentials work"
fi

echo "== 4. Real scans (Functionality)"
bash --norc "$SCANNER" >/dev/null 2>&1
rc=$?
if [[ "$rc" -eq 0 || "$rc" -eq 1 ]]; then pass "full run in a clean shell (bash --norc), exit $rc"; else fail "full run in a clean shell exited $rc"; fi

# The three runs shown in README section 4. Redirected output has no color codes.
"$SCANNER" --bogus > "$REPO_DIR/run_usage.txt" 2>&1
echo "exit=$?" >> "$REPO_DIR/run_usage.txt"
"${NOCREDS[@]}" "$SCANNER" > "$REPO_DIR/run_error.txt" 2>&1
echo "exit=$?" >> "$REPO_DIR/run_error.txt"
"$SCANNER" --json > "$REPO_DIR/run_normal.txt" 2>&1
rc=$?
echo "exit=$rc" >> "$REPO_DIR/run_normal.txt"
if [[ "$rc" -eq 0 || "$rc" -eq 1 ]]; then pass "scan with --json finished (exit $rc)"; else fail "scan with --json exited $rc: read $REPO_DIR/run_normal.txt"; fi

# Never let an account ID reach the README
for f in run_normal.txt run_error.txt run_usage.txt; do
    sed -E 's/[0-9]{12}/<account-id>/g' "$REPO_DIR/$f" > "$REPO_DIR/$f.tmp" && mv "$REPO_DIR/$f.tmp" "$REPO_DIR/$f"
done

for section in "Checking S3 buckets" "Checking security groups" "Checking EBS encryption"; do
    if grep -q "$section" "$REPO_DIR/run_normal.txt"; then pass "section ran: $section"; else fail "section did not run: $section"; fi
done

s3=$(grep -c 'Issue: S3' "$REPO_DIR/run_normal.txt")
sg=$(grep -c 'Issue: Inbound' "$REPO_DIR/run_normal.txt")
ebs=$(grep -c 'Issue: EBS' "$REPO_DIR/run_normal.txt")
note "findings in this run: S3 $s3, security groups $sg, EBS $ebs"
if [[ "$s3" -eq 0 || "$sg" -eq 0 || "$ebs" -eq 0 ]]; then
    note "a section with 0 findings has no test resource yet: see playbook steps D3 (S3), D4 (security group), D5 (EBS)"
fi

# The report file names are our own, so ls -t is safe here.
# shellcheck disable=SC2012
log=$(ls -1t posture_report_*.log 2>/dev/null | head -n 1)
# shellcheck disable=SC2012
json=$(ls -1t posture_report_*.json 2>/dev/null | head -n 1)
if [[ -n "$log" ]] && ! grep -q $'\033' "$log"; then pass "report saved as $log (plain text)"; else fail "log report missing or contains color codes"; fi
if [[ -n "$json" ]] && jq -e . "$json" >/dev/null 2>&1; then pass "JSON report $json is valid"; else fail "JSON report missing or invalid"; fi

echo "== 5. Fill README.md from the real runs (Documentation)"
# /etc/os-release is a system file that shellcheck cannot follow.
# shellcheck disable=SC1091
kali="$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}")"
awsv="$(aws --version 2>&1 | awk '{print $1}' | cut -d/ -f2)"
bashv="${BASH_VERSION%%(*}"
jqv="$(jq --version 2>&1 | sed 's/^jq-//')"
scv="$(shellcheck --version 2>/dev/null | awk '/^version:/ {print $2}')"
scv="${scv:-not installed}"
if grep -q 'FILL_KALI' README.md; then
    awk -v k="$kali" -v a="$awsv" -v b="$bashv" -v j="$jqv" -v s="$scv" '
        /FILL_KALI/       { print "| Kali Linux | " k " |"; next }
        /FILL_AWSCLI/     { print "| AWS CLI | " a " |"; next }
        /FILL_BASH/       { print "| GNU Bash | " b " |"; next }
        /FILL_JQ/         { print "| jq | " j " |"; next }
        /FILL_SHELLCHECK/ { print "| ShellCheck | " s " |"; next }
        { print }' README.md > README.md.tmp && mv README.md.tmp README.md
    pass "README section 2: versions filled from this machine"
else
    note "README section 2 versions were already filled"
fi
fill_lines FILL_USAGE_RUN "$REPO_DIR/run_usage.txt"
fill_lines FILL_ERROR_RUN "$REPO_DIR/run_error.txt"
if grep -q 'CLEAN - no findings' "$REPO_DIR/run_normal.txt"; then
    note "the scan found nothing, so README section 4 keeps FILL_NORMAL_RUN for now."
    note "create the test resources (D3-D5) and run ./test_on_kali.sh again to fill it with findings."
else
    fill_lines FILL_NORMAL_RUN "$REPO_DIR/run_normal.txt"
fi

# Keep only the newest report pair for the zip
# shellcheck disable=SC2012
ls -1t posture_report_*.log 2>/dev/null | tail -n +2 | xargs -r rm --
# shellcheck disable=SC2012
ls -1t posture_report_*.json 2>/dev/null | tail -n +2 | xargs -r rm --
note "kept only the newest report pair; raw outputs are in $REPO_DIR/run_*.txt"

echo "== 6. Still to do by hand"
if grep -n 'FILL' README.md; then
    note "replace the README lines above (names, student IDs, limitations)"
fi
missing=0
for shot in 01_error_no_creds 02_baseline 03_s3_findings 04_sg_findings 05_ebs_findings 06_full_report 07_json_report; do
    if [[ ! -f "assets/screenshots/$shot.png" ]]; then
        note "screenshot missing: assets/screenshots/$shot.png"
        missing=$((missing + 1))
    fi
done
if [[ "$missing" -eq 0 ]]; then pass "all 7 screenshots are in assets/screenshots/"; fi

finish
