#!/usr/bin/env python3
"""[T29] Soft-fail vs. hard-fail by label.

Requirement: run separate pipeline passes using label sets (canada_sf vs canada_hf) so that
soft-fail findings are only reported and hard-fail findings block.

Lab setup (Cortex public API):
  * 2 custom IaC rules labelled `canada_sf` + 2 custom IaC rules labelled `canada_hf`
  * AppSec policy "canada_sf"  -> CI trigger: reportCicd only          (soft-fail)
  * AppSec policy "canada_hf"  -> CI trigger: blockCicd + reportCicd   (hard-fail)
  Both policies are scoped to the lab repo id so no other repository is affected.

Mock pipeline (labs/t29/src = violating code, labs/t29/src-remediated = canada_hf fixed):
  option-a              single pass -> blocks (exit 1), soft findings reported alongside
  pass1-soft-fail-doc   `code scan ... --soft-fail` exactly as written in the use-case doc (informational)
  pass1-soft-fail       `cortexcli --soft-fail code scan ...` (global flag) -> exit 0, everything reported
  pass2-hard-fail       `--blocked-only` -> exit 1, only canada_hf findings
  label-pass-sf / -hf   `--rule-metadata-filter rule.label=...` -> label-isolated passes
  remediated-*          canada_hf fixed -> hard-fail pass exits 0 while canada_sf is still reported
"""
from cortex_lab import Lab, LABS, fmt_findings, parse_cli_checks, require_tools

REPO_ID = "cortex-lab/t29-sf-hf-labels"
BRANCH = "main"
SF, HF = "canada_sf", "canada_hf"

SCAN = 'cortexcli code scan --directory . --repo-id "$REPO_ID" --branch "$BRANCH" --source CORTEX_CLI'
JSON_OUT = '--output json --output-file-path "$ARTIFACTS/results.json"'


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


def run_pipeline(lab: Lab):
    pl = lab.pipeline(LABS / "t29" / "src", {"REPO_ID": REPO_ID, "BRANCH": BRANCH})
    pl.job("option-a-single-pass", f"{SCAN} {JSON_OUT}", stage="option-a", allow_failure=True)
    pl.job("pass1-soft-fail-doc", f"{SCAN} --soft-fail --output cli", stage="option-b", allow_failure=True)
    pl.job("pass1-soft-fail", f"cortexcli --soft-fail code scan --directory . --repo-id \"$REPO_ID\" "
                              f"--branch \"$BRANCH\" --source CORTEX_CLI {JSON_OUT}", stage="option-b")
    pl.job("pass2-hard-fail", f"{SCAN} --blocked-only {JSON_OUT}", stage="option-b", allow_failure=True)
    pl.job("label-pass-sf", f"{SCAN} --rule-metadata-filter rule.label={SF} {JSON_OUT}", stage="label-passes",
           allow_failure=True)
    pl.job("label-pass-hf", f"{SCAN} --rule-metadata-filter rule.label={HF} {JSON_OUT}", stage="label-passes",
           allow_failure=True)
    pl.job("remediated-pass1-soft-fail", f"cd ../src-remediated && cortexcli --soft-fail code scan --directory . "
                                         f"--repo-id \"$REPO_ID\" --branch \"$BRANCH\" --source CORTEX_CLI {JSON_OUT}",
           stage="remediated")
    pl.job("remediated-pass2-hard-fail", f"cd ../src-remediated && {SCAN} --blocked-only {JSON_OUT}",
           stage="remediated", allow_failure=True)
    return pl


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
