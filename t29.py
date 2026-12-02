#!/usr/bin/env python3
"""[T29] Soft-fail vs. hard-fail by label.

WHAT THIS LAB PROVES
    Separate pipeline passes using label sets (canada_sf vs canada_hf) work: soft-fail findings
    are only reported while hard-fail findings block, and remediating the hard-fail violations
    turns the blocking pass green while the advisory pass keeps reporting.
    Key syntax discovery: `--soft-fail` is a GLOBAL flag (`cortexcli --soft-fail code scan ...`);
    placed after `code scan` (as the doc writes it) the command is rejected.

THE TERRAFORM SCENARIO (labs/t29/)
    src/             violating code: untagged S3 bucket, unencrypted RDS instance + EBS volume
    src-remediated/  the same code with the canada_hf (encryption) violations fixed

THE RULE / POLICY MODEL
    2 custom rules labelled canada_sf (S3 tags)          -> policy: reportCicd only   (soft-fail)
    2 custom rules labelled canada_hf (RDS/EBS encrypted) -> policy: blockCicd+report (hard-fail)

THE SCAN MATRIX
    option-a              single pass -> blocks (exit 1), soft findings reported alongside
    pass1-soft-fail-doc   `code scan ... --soft-fail` exactly as the doc writes it (informational)
    pass1-soft-fail       `cortexcli --soft-fail code scan ...` -> exit 0, everything reported
    pass2-hard-fail       `--blocked-only` -> exit 1, only canada_hf findings
    label-pass-sf / -hf   `--rule-metadata-filter rule.label=...` -> label-isolated passes
    remediated-*          canada_hf fixed -> hard-fail pass exits 0, canada_sf still reported

DEBUG EVIDENCE
    Every scan (except the verbatim doc-syntax job) runs with `cortexcli --log --log-level debug`
    and LOG_LEVEL=DEBUG; each job saves job.log and wrapper-debug.log to its artifacts.
"""
from cortex_lab import DEBUG_ENV, Lab, LABS, fmt_findings, parse_cli_checks, require_tools, scan_script

REPO_ID = "cortex-lab/t29-sf-hf-labels"
BRANCH = "main"
SF, HF = "canada_sf", "canada_hf"


# ==============================================================================================
# 1. Scan commands
# ==============================================================================================
CLI = "cortexcli --log --log-level debug"
SCAN = f'{CLI} code scan --directory . --repo-id "$REPO_ID" --branch "$BRANCH" --source CORTEX_CLI'
SOFT_FAIL_SCAN = (f'{CLI} --soft-fail code scan --directory . --repo-id "$REPO_ID" --branch "$BRANCH" '
                  f'--source CORTEX_CLI')
JSON_OUT = '--output json --output-file-path "$ARTIFACTS/results.json"'


# ==============================================================================================
# 2. AppSec rules + policies
# ==============================================================================================
def setup(lab: Lab):
    print("\nProvisioning AppSec rules and policies")
    lab.create_rule("sf_costcenter", "S3 bucket must have a CostCenter tag", """definition:
  cond_type: attribute
  resource_types:
    - aws_s3_bucket
  attribute: tags.CostCenter
  operator: exists
""", [SF], severity="LOW", category="MONITORING", sub_category="TAGS_AND_METADATA")
    lab.create_rule("sf_residency", "S3 bucket must be tagged DataResidency=canada", """definition:
  cond_type: attribute
  resource_types:
    - aws_s3_bucket
  attribute: tags.DataResidency
  operator: equals
  value: canada
""", [SF], severity="MEDIUM", category="MONITORING", sub_category="TAGS_AND_METADATA")
    lab.create_rule("hf_rds", "RDS instance storage must be encrypted", """definition:
  cond_type: attribute
  resource_types:
    - aws_db_instance
  attribute: storage_encrypted
  operator: equals
  value: true
""", [HF], severity="HIGH", category="STORAGE", sub_category="ENCRYPTION")
    lab.create_rule("hf_ebs", "EBS volume must be encrypted", """definition:
  cond_type: attribute
  resource_types:
    - aws_ebs_volume
  attribute: encrypted
  operator: equals
  value: true
""", [HF], severity="HIGH", category="STORAGE", sub_category="ENCRYPTION")
    lab.create_policy("sf", f"{SF} soft-fail (report only)", block=False, report=True, label=SF)
    lab.create_policy("hf", f"{HF} hard-fail (block CI)", block=True, report=True, label=HF)


# ==============================================================================================
# 3. The pipeline
# ==============================================================================================
def run_pipeline(lab: Lab):
    pl = lab.pipeline(LABS / "t29" / "src", {"REPO_ID": REPO_ID, "BRANCH": BRANCH})

    def scan_job(name, cmd, *, stage, allow_failure=True, pre=""):
        return pl.job(name, scan_script(cmd, pre=pre), stage=stage, allow_failure=allow_failure, env=DEBUG_ENV)

    scan_job("option-a-single-pass", f"{SCAN} {JSON_OUT}", stage="option-a")
    # Doc fidelity: `--soft-fail` placed after the sub-command, exactly as the use-case doc writes it.
    pl.job("pass1-soft-fail-doc", f"{SCAN} --soft-fail --output cli", stage="option-b", allow_failure=True)
    scan_job("pass1-soft-fail", f"{SOFT_FAIL_SCAN} {JSON_OUT}", stage="option-b", allow_failure=False)
    scan_job("pass2-hard-fail", f"{SCAN} --blocked-only {JSON_OUT}", stage="option-b")
    scan_job("label-pass-sf", f"{SCAN} --rule-metadata-filter rule.label={SF} {JSON_OUT}", stage="label-passes")
    scan_job("label-pass-hf", f"{SCAN} --rule-metadata-filter rule.label={HF} {JSON_OUT}", stage="label-passes")
    scan_job("remediated-pass1-soft-fail", f"{SOFT_FAIL_SCAN} {JSON_OUT}", stage="remediated",
             allow_failure=False, pre="cd ../src-remediated\n")
    scan_job("remediated-pass2-hard-fail", f"{SCAN} --blocked-only {JSON_OUT}", stage="remediated",
             pre="cd ../src-remediated\n")
    return pl


# ==============================================================================================
# 4. The checks
# ==============================================================================================
def verify(lab: Lab, pl):
    ids = {k: r["id"] for k, r in lab.rules.items()}
    names = {r["id"]: f'[{",".join(r["labels"])}] {r["name"]}' for r in lab.rules.values()}
    sf_ids = {ids["sf_costcenter"], ids["sf_residency"]}
    hf_ids = {ids["hf_rds"], ids["hf_ebs"]}
    r = pl.results

    def rule_ids(job):
        f = r[job].findings()
        return f, ({x.check_id for x in f} if f is not None else set())

    f, got = rule_ids("option-a-single-pass")
    lab.check("Option A: single pass blocks the pipeline (exit 1) because canada_hf rules matched",
              r["option-a-single-pass"].exit_code == 1, f"exit={r['option-a-single-pass'].exit_code}")
    lab.check("Option A: canada_hf findings are BLOCK, canada_sf findings are report-only",
              f is not None and hf_ids <= got and sf_ids <= got
              and all(x.blocked for x in f if x.check_id in hf_ids)
              and not any(x.blocked for x in f if x.check_id in sf_ids),
              fmt_findings(f, names))

    doc = r["pass1-soft-fail-doc"]
    doc_rejected = "flag provided but not defined" in doc.output or "Incorrect Usage" in doc.output
    lab.check("Doc syntax `code scan ... --soft-fail` (flag after the sub-command)",
              True, f"exit={doc.exit_code}; "
              + ("rejected by cortexcli v0.111 -> --soft-fail is a GLOBAL flag: `cortexcli --soft-fail code scan ...`"
                 if doc_rejected else
                 f"accepted; {len(parse_cli_checks(doc.output))} findings printed"),
              informational=True)

    f, got = rule_ids("pass1-soft-fail")
    lab.check("Pass 1 (soft-fail): exits 0 even though canada_hf would block",
              r["pass1-soft-fail"].exit_code == 0, f"exit={r['pass1-soft-fail'].exit_code}")
    lab.check("Pass 1 (soft-fail): reports both canada_sf and canada_hf findings",
              hf_ids <= got and sf_ids <= got, fmt_findings(f, names))

    f, got = rule_ids("pass2-hard-fail")
    lab.check("Pass 2 (hard-fail, --blocked-only): exits 1", r["pass2-hard-fail"].exit_code == 1,
              f"exit={r['pass2-hard-fail'].exit_code}")
    lab.check("Pass 2 (hard-fail, --blocked-only): output contains only blocking canada_hf findings",
              f is not None and got and got <= hf_ids and all(x.blocked for x in f), fmt_findings(f, names))

    f, got = rule_ids("label-pass-sf")
    lab.check("Label pass rule.label=canada_sf: only canada_sf rules evaluated, exit 0 (advisory)",
              r["label-pass-sf"].exit_code == 0 and got == sf_ids,
              f"exit={r['label-pass-sf'].exit_code}\n{fmt_findings(f, names)}")
    f, got = rule_ids("label-pass-hf")
    lab.check("Label pass rule.label=canada_hf: only canada_hf rules evaluated, exit 1 (blocking)",
              r["label-pass-hf"].exit_code == 1 and got == hf_ids,
              f"exit={r['label-pass-hf'].exit_code}\n{fmt_findings(f, names)}")

    f, got = rule_ids("remediated-pass1-soft-fail")
    lab.check("Remediated code, Pass 1: canada_sf findings still reported, exit 0",
              r["remediated-pass1-soft-fail"].exit_code == 0 and sf_ids <= got and not (got & hf_ids),
              f"exit={r['remediated-pass1-soft-fail'].exit_code}\n{fmt_findings(f, names)}")
    f, got = rule_ids("remediated-pass2-hard-fail")
    lab.check("Remediated code, Pass 2: no blocking findings -> pipeline passes (exit 0)",
              r["remediated-pass2-hard-fail"].exit_code == 0 and not any(x.blocked for x in (f or [])),
              f"exit={r['remediated-pass2-hard-fail'].exit_code}\n{fmt_findings(f, names)}")


def main():
    require_tools("cortexcli")
    lab = Lab("t29", "Soft-Fail vs. Hard-Fail by Label",
              "Separate pipeline passes using label sets (canada_sf vs canada_hf): soft-fail reports, hard-fail blocks.",
              REPO_ID)
    with lab:
        setup(lab)
        pl = run_pipeline(lab)
        verify(lab, pl)
    raise SystemExit(lab.report())


if __name__ == "__main__":
    main()
