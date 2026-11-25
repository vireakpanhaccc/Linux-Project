# INSTRUCTIONS.md — Build Plan

A phased walkthrough from an empty folder to a submittable zip. Each phase ends
with something you can run and screenshot. Build in this order — don't jump
ahead, because each check is easier to debug in isolation.

> Companion docs: **CHECKS.md** (exact commands per check), **SETUP.md**
> (credentials + test resources), **RUBRIC.md** (what earns points),
> **README_TEMPLATE.md** (fill this in as you go).

---

## Phase 0 — Folder & skeleton (30 min)

1. Create the project folder and files:
   ```
   CYBR352_Project_<GroupName>/
   ├── aws_posture_scan.sh      # main script
   ├── README.md                # start from README_TEMPLATE.md
   ├── references.txt           # optional, collect links as you go
   └── assets/
       └── screenshots/         # drop demo screenshots here
   ```
2. Put the required header at the top of the script:
   ```bash
   #!/bin/bash
   set -euo pipefail
   ```
3. `chmod +x aws_posture_scan.sh`
4. Stub out the functions (empty bodies with a comment each) in the order listed
   in CLAUDE.md → "Functions". Write `main` to just call `check_deps` and
   `preflight` for now.
5. Run `bash -n aws_posture_scan.sh` (syntax check) and `shellcheck
   aws_posture_scan.sh`. Get them clean *before* adding logic.

**Done when:** the empty skeleton runs without syntax errors and shellcheck is quiet.

---

## Phase 1 — Preflight: dependencies, credentials, region (1 hr)

This is your Error Handling score (20 pts) in miniature — do it well.

1. **`check_deps`** — confirm `aws` and `jq` exist with `command -v`. If missing,
   print a clear message to **stderr** and `exit 2`.
2. **`preflight`** — run `aws sts get-caller-identity`. If it fails, the creds are
   missing or the session token expired → explain that to stderr and `exit 2`.
3. **Region** — resolve from `${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}`
   into a `REGION` variable; pass `--region "$REGION"` on calls (or export it).
4. Add the `log_info/log_warn/log_error` helpers now and use them everywhere.

**Test the failure paths on purpose:** unset your creds and confirm it exits 2
with a helpful message. Screenshot this — the rubric explicitly wants an **error
case** in your README.

**Done when:** running with good creds prints "preflight OK"; running with no/expired
creds exits 2 with a clear stderr message.

---

## Phase 2 — Findings plumbing + report (1 hr)

Build the reporting spine before the checks, so each check just feeds it.

1. **`add_finding <SEVERITY> <RESOURCE> <ISSUE> <RECOMMENDATION>`** — append one
   record to a temp file (tab-separated is easiest) or a Bash array.
2. **`generate_report`** — read the findings back and print:
   - a per-severity count (e.g. `CRITICAL:1  HIGH:2  MEDIUM:1  LOW:3`)
   - a readable table of findings (colorized by severity)
   - a one-line verdict + a timestamped log file:
     `posture_report_$(date +%F_%H%M%S).log`
3. Decide the exit code from the findings: any finding → `exit 1`, else `exit 0`.

Test it by hard-calling `add_finding HIGH "test" "fake issue" "fix it"` once in
`main`, confirm the report renders, then remove the test line.

**Done when:** a fake finding shows up correctly in the table, counts, and log file.

---

## Phase 3 — Check 1: S3 exposure (1–2 hrs)

Follow **CHECKS.md → Section 1** for the exact commands. Order inside `check_s3`:

1. List bucket names: `aws s3api list-buckets --query 'Buckets[].Name' --output text`.
2. Loop each bucket. For each, run the three sub-checks (public access,
   encryption, versioning), calling `add_finding` on a fail.
3. **Mind the `set -e` trap:** `get-bucket-encryption` and
   `get-public-access-block` *error when not configured* — that error IS the
   finding. Wrap them: `if ! out=$(aws ... 2>/dev/null); then add_finding ...`.

**Generate a finding to see:** create a test bucket (SETUP.md → Test resources),
leave it unencrypted / without a public-access-block, rerun. Screenshot the hit.

**Done when:** an insecure test bucket produces the right findings and a clean
bucket produces none.

---

## Phase 4 — Check 2: Security-group exposure (1–2 hrs)

Follow **CHECKS.md → Section 2**.

1. `aws ec2 describe-security-groups` → iterate groups and their `IpPermissions`.
2. Flag any inbound rule whose `IpRanges[].CidrIp == "0.0.0.0/0"` (and
   `Ipv6Ranges[].CidrIpv6 == "::/0"`).
3. Severity by port: 22/3389 or a DB port (3306/5432/1433/27017) open to the
   world = HIGH; `-1` / all-ports = CRITICAL; 80/443 open = INFO (that's normal).

**Generate a finding:** open port 22 to the world on your default SG
(SETUP.md), rerun, screenshot, then **revoke it**.

**Done when:** an SSH-open-to-world rule is flagged HIGH; web ports are INFO, not noise.

---

## Phase 5 — Check 3: EBS encryption (45 min)

Follow **CHECKS.md → Section 3**.

1. `aws ec2 describe-volumes` → flag any with `Encrypted == false` (MEDIUM).
2. Optional nice touch: `aws ec2 get-ebs-encryption-by-default` → if `false`,
   one account-level MEDIUM finding.

**Generate a finding:** create a 1 GiB unencrypted volume (SETUP.md), rerun,
screenshot, then **delete it**.

**Done when:** an unencrypted volume is flagged; encrypted ones are not.

---

## Phase 6 — Flags, polish, shellcheck (1 hr)

1. Add simple flags in `main` via a `case` statement:
   - `-h/--help` — usage text, `exit 0`
   - `-r/--region <r>` — override region
   - optional `--json` — also write a `.json` report
2. Re-run `shellcheck` and fix every warning. Quote all variables. Replace any
   stray hardcoded value with a variable.
3. Re-run `bash -n` and a full clean run.

**Done when:** `--help` works, shellcheck is clean, no hardcoded paths/region remain.

---

## Phase 7 — Documentation (2 hrs — worth 30 pts)

Fill in **README_TEMPLATE.md** → save as `README.md`. All 6 sections required:
Overview, Dependencies, Usage, Example Output, Functions, References.
Paste **real** terminal output (normal run *and* an error run). Make sure the
example output **matches what the script actually prints** — graders check this.

See **RUBRIC.md → Documentation** for the exact checklist.

---

## Phase 8 — Final check & package (30 min)

Run the pre-submission checklist in **RUBRIC.md**, then:
```bash
cd ..
zip -r CYBR352_Project_<GroupName>.zip CYBR352_Project_<GroupName>/
```
Submit via the course portal before **Nov 30, 2026 11:59 PM**.

---

## Recommended script skeleton (structure only — you fill the bodies)

```bash
#!/bin/bash
# aws_posture_scan.sh — AWS Cloud Security Posture Scanner (CYBR 352)
set -euo pipefail

# ── Globals ────────────────────────────────────────────────
REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
FINDINGS_FILE="$(mktemp)"            # temp store, tab-separated
REPORT_FILE="posture_report_$(date +%F_%H%M%S).log"

# ── Logging (errors/warnings to stderr) ────────────────────
log_info()  { echo "[INFO]  $*"; }
log_warn()  { echo "[WARN]  $*" >&2; }
log_error() { echo "[ERROR] $*" >&2; }

# ── Findings recorder ──────────────────────────────────────
add_finding() {  # $1=sev $2=resource $3=issue $4=recommendation
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >> "$FINDINGS_FILE"
}

# ── Preflight ──────────────────────────────────────────────
check_deps() { :; }   # verify aws + jq, else exit 2
preflight()  { :; }   # sts get-caller-identity, resolve REGION, else exit 2

# ── Sections (see CHECKS.md) ───────────────────────────────
check_s3()              { :; }
check_security_groups() { :; }
check_ebs()             { :; }

# ── Report ─────────────────────────────────────────────────
generate_report() { :; }  # counts + table + log, decide exit 0/1

# ── Main ───────────────────────────────────────────────────
main() {
  # parse flags (-h/--help, -r/--region, --json) with a case statement
  check_deps
  preflight
  check_s3
  check_security_groups
  check_ebs
  generate_report
}
main "$@"
```
