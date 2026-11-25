# RUBRIC.md — Grading Targets & Pre-Submission Checklist

Official total: **100 points**. Each criterion below is expanded into concrete
"done when" items so you (and Claude Code) can self-grade before submitting.

---

## Functionality — 30 pts
*Script runs end-to-end without crashing; all core features implemented; correct output.*

- [ ] Runs start-to-finish on the live sandbox with **no crash/unhandled error**
- [ ] **All three sections** execute and produce output: S3, security groups, EBS
- [ ] Findings are **correct**: insecure test resources are caught; clean ones are not
- [ ] No manual intervention needed mid-run (fully automated after creds are set)
- [ ] Report clearly shows what was found (resource, issue, severity)

## Error Handling — 20 pts
*`set -euo pipefail`; input validation; dependency checks; stderr messages; graceful exits.*

- [ ] `set -euo pipefail` at the top of the script
- [ ] **Dependency check** for `aws` and `jq` (clear message + `exit 2` if missing)
- [ ] **Credential/preflight check** (`sts get-caller-identity`) with a helpful
      message when the session token is missing/expired
- [ ] Expected `aws` "not configured" errors are **handled, not fatal**
      (the `set -e` trap — see CHECKS.md)
- [ ] Error/warning messages go to **stderr** (`>&2`); info to stdout
- [ ] Meaningful **exit codes**: 0 clean · 1 findings · 2 preflight/usage error
- [ ] At least one failure path tested and shown in the README

## Code Quality — 20 pts
*Readable, inline comments, functions used well, no hardcoded paths, shellcheck-clean.*

- [ ] Logic split into **functions** (not one long body) — see CLAUDE.md
- [ ] **Inline comments** throughout explaining non-obvious steps
- [ ] **No hardcoded** region, account ID, ARN, or paths — use variables / `$(date)`
- [ ] All variables **quoted** (`"$var"`); `[[ ]]` for tests; `local` in functions
- [ ] **`shellcheck aws_posture_scan.sh` passes with no warnings**
- [ ] `bash -n aws_posture_scan.sh` passes (syntax)

## Documentation — 30 pts
*README.md has all 6 sections; references cited; example output matches real behavior.*

README.md must contain, in order:
- [ ] **1. Overview** — what the script does, which topic, **team member names + IDs**
- [ ] **2. Dependencies** — tools required **with install commands** (`sudo apt install awscli jq`)
- [ ] **3. Usage** — how to run; all flags/args; example invocation
- [ ] **4. Example Output** — a real terminal run (or screenshot), **normal AND error** cases
- [ ] **5. Functions** — each function: what it does, inputs, outputs
- [ ] **6. References** — man pages, AWS docs, tool docs, resources used
- [ ] Example output **matches** what the script actually prints (graders compare)

---

## Deliverables & packaging

Required minimum: 1 main script + README.md + inline comments; **≥3 functional
sections** (you have S3 + security groups + EBS = 3, plus preflight).

```
CYBR352_Project_<GroupName>/
├── aws_posture_scan.sh      # main script (chmod +x)
├── README.md                # all 6 sections
├── references.txt           # optional
├── posture_report_*.log     # optional: a sample output run
└── assets/
    └── screenshots/         # normal run + error run + a real finding
```
Zip the **whole folder**:
```bash
zip -r CYBR352_Project_<GroupName>.zip CYBR352_Project_<GroupName>/
```
Filename: `CYBR352_Project_<GroupName>.zip` · Submit via course portal before
**Nov 30, 2026 11:59 PM**.

---

## Final pre-submission checklist (run in order)

```bash
shellcheck aws_posture_scan.sh         # must be clean  → Code Quality
bash -n aws_posture_scan.sh            # syntax ok
bash --norc aws_posture_scan.sh        # runs in a clean shell
```
Then confirm:
- [ ] Fresh sandbox session + reloaded creds → full run works
- [ ] Each of the 3 sections has produced a real finding at least once (screenshot in assets/)
- [ ] Error run (bad/no creds) screenshot in assets/
- [ ] README's example output copied from a **real** run, both cases
- [ ] Team names + IDs filled in (Overview)
- [ ] No hardcoded account/region/paths left in the script
- [ ] All test resources cleaned up in the sandbox (budget)
- [ ] Folder zipped with the correct name

---

## Where each point comes from (quick map)

| Build phase (INSTRUCTIONS.md) | Rubric area |
|-------------------------------|-------------|
| Phase 1 preflight | Error Handling |
| Phase 2 report + exit codes | Error Handling + Functionality |
| Phases 3–5 the three checks | Functionality |
| Phase 6 flags + shellcheck | Code Quality |
| Phase 7 README | Documentation |
