#!/usr/bin/env python3
"""[T15] CLI flag parity (production gate).

WHAT THIS LAB PROVES
    The cortexcli equivalents of the Checkov production-gate flags work, with different syntax:
      --policy-metadata-filter policy.label  ->  --rule-metadata-filter rule.label=<label>
      --skip-check CKV*                      ->  --skip-rule <built-in families> (APPSEC_AWS_*, ...)
      EVAL_TF_PLAN_AFTER_UNKNOWN=true        ->  --eval-tf-plan-after-unknown
    End state: a production gate where only the labelled custom rules run (and block) while
    built-in rules are skipped and "known after apply" values don't produce false positives.

THE TERRAFORM SCENARIO (labs/t15/tf)
    AWS KMS key + S3 buckets. Two custom rules (label t15_prod_gate) are provisioned:
      R1  aws_s3_bucket must have tags.DataClassification   - violated by aws_s3_bucket.scratch
      R2  aws_kms_key must have rotation_period_in_days     - computed by AWS, so the plan says
                                                              "known after apply": a false positive
                                                              unless after-unknown evaluation is on

THE SCAN MATRIX
    baseline (all rules) -> each Checkov flag's literal translation -> each cortexcli equivalent
    -> the final production-gate command combining all of them.

DEBUG EVIDENCE
    Every scan runs with `cortexcli --log --log-level debug` and LOG_LEVEL=DEBUG; each job saves
    job.log (scanner debug) and wrapper-debug.log (Go wrapper) to its artifacts directory.
"""
import re

from cortex_lab import (DEBUG_ENV, Lab, LABS, explain_cli_error, fmt_findings, require_tools,
                        scan_script)

REPO_ID = "cortex-lab/t15-flag-parity"
LABEL = "t15_prod_gate"


# ==============================================================================================
# 1. Scan commands
# ==============================================================================================
# NOTE: the use-case doc says `--framework terraform_plan`; cortexcli v0.111 only accepts
# `terraformplan` (case-insensitive). The `doc-framework-value` job records that discrepancy.
SCAN = ('cortexcli --log --log-level debug code scan --file tfplan.json --framework terraformplan '
        '--repo-root-for-plan-enrichment "$(pwd)" --repo-id "$REPO_ID" --branch "$BRANCH" --source CORTEX_CLI '
        '--output json --output-file-path "$ARTIFACTS/results.json"')

TERRAFORM = """terraform init -input=false -no-color
terraform plan -input=false -no-color -out=tfplan.binary
terraform show -json tfplan.binary > tfplan.json
cp tfplan.json "$ARTIFACTS/"
"""


# ==============================================================================================
# 2. AppSec rules + policies
# ==============================================================================================
def setup(lab: Lab):
    print("\nProvisioning AppSec rules and policies")
    lab.create_rule("r1_tag", "S3 bucket must have a DataClassification tag", """definition:
  cond_type: attribute
  resource_types:
    - aws_s3_bucket
  attribute: tags.DataClassification
  operator: exists
""", [LABEL], severity="HIGH", category="MONITORING", sub_category="TAGS_AND_METADATA")
    lab.create_rule("r2_rotation", "KMS key must have a rotation period", """definition:
  cond_type: attribute
  resource_types:
    - aws_kms_key
  attribute: rotation_period_in_days
  operator: exists
""", [LABEL], severity="HIGH", category="STORAGE", sub_category="ENCRYPTION")
    lab.create_policy("builtin", "built-in rules advisory (CLI report only)", block=False, report=True)
    lab.create_policy("custom", f"custom rules gate label={LABEL} (block CI)", block=True, report=True, label=LABEL)


# ==============================================================================================
# 3. Interpreting scan results
# ==============================================================================================
def builtin_skip_pattern(findings) -> str:
    """Derive `--skip-rule` wildcards for every built-in rule family seen (e.g. APPSEC_AWS_*,
    APPSEC2_AWS_*). A plain 'APPSEC*' wildcard would also skip APPSEC_CUSTOM_* rules."""
    families = sorted({re.sub(r"_[^_]+$", "_*", f.check_id) for f in findings if not f.is_custom})
    return ",".join(families)


# ==============================================================================================
# 4. The lab
# ==============================================================================================
def main():
    require_tools("cortexcli", "terraform")
    lab = Lab("t15", "CLI Flag Parity (Production Gate)",
              "--policy-metadata-filter / --skip-check CKV* / EVAL_TF_PLAN_AFTER_UNKNOWN parity: "
              "only custom rules run (and block) when built-in rules are skipped.", REPO_ID)
    with lab:
        setup(lab)
        ids = {k: r["id"] for k, r in lab.rules.items()}
        names = {r["id"]: r["name"] for r in lab.rules.values()}
        custom_ids = set(ids.values())

        # ---------------------------------------------------------------- pipeline
        pl = lab.pipeline(LABS / "t15" / "tf", {
            "REPO_ID": REPO_ID, "BRANCH": "main",
            "AWS_ACCESS_KEY_ID": "mock-access-key", "AWS_SECRET_ACCESS_KEY": "mock-secret-key",
        })
        tf = pl.job("terraform-plan", TERRAFORM, stage="build")
        if tf.exit_code != 0:
            lab.check("terraform plan produced tfplan.json", False, tf.output[-2000:])
            raise SystemExit(lab.report())

        def scan_job(name, cmd, *, stage="scan", extra_env=None):
            return pl.job(name, scan_script(cmd), stage=stage, allow_failure=True,
                          env={**DEBUG_ENV, **(extra_env or {})})

        doc_fw = scan_job("doc-framework-value",
                          SCAN.replace("--framework terraformplan", "--framework terraform_plan"))
        base = scan_job("baseline-all-rules", SCAN)
        doc_filter = scan_job("checkov-style-policy-metadata-filter",
                              f"{SCAN} --policy-metadata-filter policy.label={LABEL}")
        label = scan_job("rule-metadata-filter-label", f"{SCAN} --rule-metadata-filter rule.label={LABEL}")
        skip_all = scan_job("skip-rule-APPSEC-wildcard", f"{SCAN} --skip-rule 'APPSEC*'")

        base_f = base.findings() or []
        skip_pattern = builtin_skip_pattern(base_f) or "APPSEC_AWS_*,APPSEC2_AWS_*"
        builtin_env = {"BUILTIN_RULES": skip_pattern}
        skip_builtin = scan_job("skip-rule-builtin-families", f'{SCAN} --skip-rule "$BUILTIN_RULES"',
                                extra_env=builtin_env)

        custom_only = f'{SCAN} --skip-rule "$BUILTIN_RULES"'
        au_off = scan_job("after-unknown-off", custom_only, stage="after-unknown", extra_env=builtin_env)
        au_flag = scan_job("after-unknown-flag", f"{custom_only} --eval-tf-plan-after-unknown",
                           stage="after-unknown", extra_env=builtin_env)
        au_cortex_env = scan_job("after-unknown-cortex-env", custom_only, stage="after-unknown",
                                 extra_env={**builtin_env, "CORTEX_CODE_EVAL_TF_PLAN_AFTER_UNKNOWN": "true"})
        au_checkov_env = scan_job("after-unknown-checkov-env", custom_only, stage="after-unknown",
                                  extra_env={**builtin_env, "EVAL_TF_PLAN_AFTER_UNKNOWN": "true"})
        gate = scan_job("production-gate",
                        f'{SCAN} --skip-rule "$BUILTIN_RULES" --rule-metadata-filter rule.label={LABEL} '
                        f'--eval-tf-plan-after-unknown', stage="gate", extra_env=builtin_env)

        # ---------------------------------------------------------------- checks: baseline
        lab.check("Doc value `--framework terraform_plan`", True,
                  f"exit={doc_fw.exit_code}; {explain_cli_error(doc_fw.output)}",
                  informational=True)
        builtin = [f for f in base_f if not f.is_custom]
        custom = [f for f in base_f if f.check_id in custom_ids]
        other_custom = [f for f in base_f if f.is_custom and f.check_id not in custom_ids]
        lab.check("Baseline: built-in (OOTB) findings are reported as advisory (not blocking)",
                  builtin and not any(f.blocked for f in builtin),
                  f"{len(builtin)} built-in findings, blocked={sum(f.blocked for f in builtin)}")
        lab.check(f"Baseline: custom rules labelled {LABEL} are BLOCK and cortexcli exits 1",
                  base.exit_code == 1 and custom and all(f.blocked for f in custom),
                  f"exit={base.exit_code}\n{fmt_findings(custom, names)}")
        lab.check("Baseline: other tenant custom rules (not labelled) are only reported by the advisory policy",
                  not any(f.blocked for f in other_custom), f"{len(other_custom)} findings from other custom rules",
                  informational=True)
        tf_src = (LABS / "t15" / "tf" / "main.tf").read_text().splitlines()

        def enriched(f):
            lo, hi = (f.line_range + [0, 0])[:2]
            return f.code_block.lstrip().startswith("resource ") and 0 < lo <= hi <= len(tf_src) \
                and tf_src[lo - 1].startswith("resource ")
        lab.check("Baseline: plan findings are enriched with main.tf code blocks and line numbers "
                  "(--repo-root-for-plan-enrichment)",
                  custom and all(enriched(f) for f in custom),
                  "\n".join(sorted({f"{f.resource} -> main.tf:{f.line_range[0]}-{f.line_range[-1]} "
                                    f"({tf_src[f.line_range[0] - 1].strip()})" for f in custom if f.line_range})))

        # --------------------------------------- checks: label filter (--policy-metadata-filter)
        rejected = "flag provided but not defined" in doc_filter.output
        lab.check("Checkov flag `--policy-metadata-filter policy.label=...`", True,
                  f"exit={doc_filter.exit_code}; " + ("not a cortexcli flag (v0.111) -> use "
                                                      "`--rule-metadata-filter rule.label=<label>`"
                                                      if rejected else "accepted by cortexcli"),
                  informational=True)

        lf = label.findings() or []
        lf_custom = [f for f in lf if f.is_custom]
        lf_builtin = [f for f in lf if not f.is_custom]
        lab.check(f"Parity for policy.label: `--rule-metadata-filter rule.label={LABEL}` keeps only the labelled "
                  "custom rules (other custom rules excluded) and they block (exit 1)",
                  label.exit_code == 1 and lf_custom and {f.check_id for f in lf_custom} <= custom_ids
                  and all(f.blocked for f in lf_custom),
                  f"exit={label.exit_code}\n{fmt_findings(lf_custom, names)}")
        lab.check("`--rule-metadata-filter` does not filter built-in rules", True,
                  f"{len(lf_builtin)} built-in findings still evaluated (report-only, non-blocking) -> combine with "
                  "`--skip-rule <built-in families>` to run custom rules only (see production-gate job)",
                  informational=True)

        # ------------------------------------------------- checks: skip rules (--skip-check CKV*)
        sa = skip_all.findings()
        lab.check("`--skip-rule 'APPSEC*'` (literal translation of --skip-check CKV*)", True,
                  f"exit={skip_all.exit_code}; remaining findings={len(sa or [])} "
                  f"(custom={sum(f.is_custom for f in sa or [])}) -> the wildcard also matches APPSEC_CUSTOM_*, "
                  "so it skips custom rules too; skip built-in families instead",
                  informational=True)

        sb = skip_builtin.findings()
        lab.check("Parity for --skip-check CKV*: `--skip-rule <built-in families>` leaves only custom rules, "
                  "which still block (exit 1)",
                  skip_builtin.exit_code == 1 and sb and all(f.is_custom for f in sb),
                  f"--skip-rule \"{skip_pattern}\"\nexit={skip_builtin.exit_code}; built-in findings left="
                  f"{sum(not f.is_custom for f in sb or [])}; other tenant custom findings="
                  f"{sum(f.is_custom and f.check_id not in custom_ids for f in sb or [])}\n"
                  + fmt_findings([f for f in sb or [] if f.check_id in custom_ids], names))

        # ----------------------------------- checks: after-unknown (EVAL_TF_PLAN_AFTER_UNKNOWN)
        def r2_failed(job):
            return any(f.check_id == ids["r2_rotation"] for f in (job.findings() or []))

        def r2_only(job):
            return fmt_findings([f for f in (job.findings() or []) if f.check_id in custom_ids], names)

        lab.check("Without after-unknown evaluation the rotation-period rule is a false positive on aws_kms_key.s3 "
                  "(rotation_period_in_days is 'known after apply')", r2_failed(au_off), r2_only(au_off))
        lab.check("Parity for EVAL_TF_PLAN_AFTER_UNKNOWN: `--eval-tf-plan-after-unknown` treats unknown values "
                  "as set (rotation-period rule passes)", au_flag.findings() is not None and not r2_failed(au_flag),
                  r2_only(au_flag))
        lab.check("`CORTEX_CODE_EVAL_TF_PLAN_AFTER_UNKNOWN=true` env var has the same effect",
                  au_cortex_env.findings() is not None and not r2_failed(au_cortex_env), r2_only(au_cortex_env))
        lab.check("Checkov env var `EVAL_TF_PLAN_AFTER_UNKNOWN=true`", True,
                  "honoured by the embedded scanner" if not r2_failed(au_checkov_env)
                  else "NOT honoured -> use --eval-tf-plan-after-unknown / CORTEX_CODE_EVAL_TF_PLAN_AFTER_UNKNOWN",
                  informational=True)

        # ---------------------------------------------------------------- checks: the full gate
        gf = gate.findings()
        lab.check("Production gate (skip built-ins + label filter + after-unknown): only the true custom "
                  "violation (R1 on aws_s3_bucket.scratch) blocks, exit 1",
                  gate.exit_code == 1 and gf is not None
                  and {(f.check_id, f.resource) for f in gf} == {(ids["r1_tag"], "aws_s3_bucket.scratch")}
                  and all(f.blocked for f in gf),
                  f"exit={gate.exit_code}\n{fmt_findings(gf, names)}")
    raise SystemExit(lab.report())


if __name__ == "__main__":
    main()
