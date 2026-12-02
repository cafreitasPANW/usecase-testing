#!/usr/bin/env python3
"""[T19] Terraform plan deep scan.

WHAT THIS LAB PROVES
    Scanning tfplan.json (instead of raw .tf files) makes findings reflect *resolved* plan values -
    variables from -var-file, for_each expansions, conditionals, provider default_tags - and
    `--repo-root-for-plan-enrichment` maps those findings back to .tf lines. It also measures what
    `--deep-analysis` adds (nothing) and breaks (the .tf source mapping).

THE TERRAFORM SCENARIO (labs/t19/tf)
    AWS S3 buckets built from prod.tfvars (not auto-loaded: values exist only in the plan).
    Three custom rules (label t19_plan) whose outcome depends on plan-time values:
      C1  aws_s3_bucket tags_all.Owner exists                 (provider default_tags)
      C2  aws_s3_bucket_versioning status == Enabled          (prod conditional via prod.tfvars)
      C3  aws_s3_bucket_public_access_block block_public_acls (for_each; the "assets" instance is public)

THE SCAN MATRIX
    doc-command              the exact command from the use-case doc (informational; it fails)
    plan-deep-scan           corrected doc command: terraformplan + --deep-analysis + enrichment
    plan-enriched-scan       the same without --deep-analysis (source-mapping comparison)
    plan-deep-scan-space-true  `--deep-analysis true` (the doc's broken boolean syntax)
    plan-scan-no-enrichment  baseline: findings point at tfplan.json
    static-source-scan       baseline: raw .tf scan gives a different (wrong) answer

DEBUG EVIDENCE
    Every scan (except the verbatim doc command) runs with `cortexcli --log --log-level debug` and
    LOG_LEVEL=DEBUG; each job saves job.log (scanner debug) and wrapper-debug.log to its artifacts.
"""
import json

from cortex_lab import (DEBUG_ENV, Lab, LABS, explain_cli_error, fmt_findings, graph_stats,
                        require_tools, scan_script)

OWNER, NAME = "cortex-lab", "t19-plan-deep-scan"
REPO_ID = f"{OWNER}/{NAME}"
LABEL = "t19_plan"


# ==============================================================================================
# 1. Scan commands
# ==============================================================================================
TERRAFORM = """terraform init -input=false -no-color
terraform plan -input=false -no-color -var-file=prod.tfvars -out=tfplan.binary
terraform show -json tfplan.binary > tfplan.json
cp tfplan.json "$ARTIFACTS/"
"""

# Verbatim from the use-case document (step 3). Kept untouched - including the rejected
# `terraform_plan` framework name and the broken `--deep-analysis true` syntax - so the lab
# records how it fails; informational only.
DOC_COMMAND = """cortexcli \\
  --api-base-url "${CORTEX_API_URL}" \\
  --api-key "${CORTEX_API_KEY}" \\
  --api-key-id "${CORTEX_API_KEY_ID}" \\
  code scan \\
  --file tfplan.json \\
  --framework terraform_plan \\
  --repo-root-for-plan-enrichment "$(pwd)" \\
  --deep-analysis true \\
  --repo-id "${CI_REPO_OWNER}/${CI_REPO_NAME}" \\
  --branch "${CI_COMMIT_BRANCH}" \\
  --source "CORTEX_CLI"
"""

# Same command with the two corrections cortexcli v0.111 needs (`terraformplan`, boolean flag
# syntax), plus debug logging and JSON output for the assertions.
DEEP_SCAN = """cortexcli \\
  --log --log-level debug \\
  --api-base-url "${CORTEX_API_URL}" \\
  --api-key "${CORTEX_API_KEY}" \\
  --api-key-id "${CORTEX_API_KEY_ID}" \\
  code scan \\
  --file tfplan.json \\
  --framework terraformplan \\
  --repo-root-for-plan-enrichment "$(pwd)" \\
  --deep-analysis \\
  --repo-id "${CI_REPO_OWNER}/${CI_REPO_NAME}" \\
  --branch "${CI_COMMIT_BRANCH}" \\
  --source "CORTEX_CLI" \\
  --output json --output-file-path "$ARTIFACTS/results.json"
"""

DEEP_SCAN_SPACE_TRUE = DEEP_SCAN.replace("--deep-analysis \\", "--deep-analysis true \\")
ENRICHED_SCAN = DEEP_SCAN.replace("  --deep-analysis \\\n", "")

PLAN_ONLY = ('cortexcli --log --log-level debug code scan --file tfplan.json --framework terraformplan '
             '--repo-id "${CI_REPO_OWNER}/${CI_REPO_NAME}" --branch "${CI_COMMIT_BRANCH}" --source CORTEX_CLI '
             '--output json --output-file-path "$ARTIFACTS/results.json"')

STATIC = ('cortexcli --log --log-level debug code scan --directory . --framework terraform '
          '--repo-id "${CI_REPO_OWNER}/${CI_REPO_NAME}" --branch "${CI_COMMIT_BRANCH}" --source CORTEX_CLI '
          '--output json --output-file-path "$ARTIFACTS/results.json"')


# ==============================================================================================
# 2. AppSec rules + policies
# ==============================================================================================
def setup(lab: Lab):
    print("\nProvisioning AppSec rules and policies")
    lab.create_rule("c1_owner", "S3 bucket must carry an Owner tag (incl. provider default_tags)", """definition:
  cond_type: attribute
  resource_types:
    - aws_s3_bucket
  attribute: tags_all.Owner
  operator: exists
""", [LABEL], severity="MEDIUM", category="MONITORING", sub_category="TAGS_AND_METADATA")
    lab.create_rule("c2_versioning", "S3 bucket versioning must be Enabled", """definition:
  cond_type: attribute
  resource_types:
    - aws_s3_bucket_versioning
  attribute: versioning_configuration.status
  operator: equals
  value: Enabled
""", [LABEL], severity="MEDIUM", category="STORAGE", sub_category="VERSIONING")
    lab.create_rule("c3_public", "S3 public access block must block public ACLs", """definition:
  cond_type: attribute
  resource_types:
    - aws_s3_bucket_public_access_block
  attribute: block_public_acls
  operator: equals
  value: true
""", [LABEL], severity="HIGH", category="PUBLIC", sub_category="STORAGE_BUCKETS")
    lab.create_policy("builtin", "built-in rules advisory (CLI report only)", block=False, report=True)
    lab.create_policy("custom", f"custom rules gate label={LABEL} (block CI)", block=True, report=True, label=LABEL)


# ==============================================================================================
# 3. The lab
# ==============================================================================================
def main():
    require_tools("cortexcli", "terraform")
    lab = Lab("t19", "Terraform Plan Deep Scan",
              "Scan tfplan.json together with the Terraform source so findings reflect resolved plan values.",
              REPO_ID)
    with lab:
        setup(lab)
        ids = {k: r["id"] for k, r in lab.rules.items()}
        names = {r["id"]: r["name"] for r in lab.rules.values()}
        custom_ids = set(ids.values())

        # ---------------------------------------------------------------- pipeline
        pl = lab.pipeline(LABS / "t19" / "tf", {
            "CI_REPO_OWNER": OWNER, "CI_REPO_NAME": NAME, "CI_COMMIT_BRANCH": "main",
            "AWS_ACCESS_KEY_ID": "mock-access-key", "AWS_SECRET_ACCESS_KEY": "mock-secret-key",
        })
        tf = pl.job("terraform-plan", TERRAFORM, stage="build")
        if tf.exit_code != 0:
            lab.check("terraform plan produced tfplan.json", False, tf.output[-2000:])
            raise SystemExit(lab.report())

        doc = pl.job("doc-command", DOC_COMMAND, stage="scan", allow_failure=True)

        def scan_job(name, cmd, *, stage="scan"):
            return pl.job(name, scan_script(cmd), stage=stage, allow_failure=True, env=DEBUG_ENV)

        deep = scan_job("plan-deep-scan", DEEP_SCAN)
        enriched = scan_job("plan-enriched-scan", ENRICHED_SCAN)
        deep_true = scan_job("plan-deep-scan-space-true", DEEP_SCAN_SPACE_TRUE)
        plan_only = scan_job("plan-scan-no-enrichment", PLAN_ONLY, stage="compare")
        static = scan_job("static-source-scan", STATIC, stage="compare")

        # ---------------------------------------------------------------- checks: plan resolution
        plan = json.loads((LABS / "t19" / "tf" / "tfplan.json").read_text())
        planned = [r["address"] for r in plan["resource_changes"]]
        lab.check("terraform plan resolved prod.tfvars: 3 for_each instances per resource type (9 resources)",
                  len(planned) == 9 and any('["assets"]' in a for a in planned), "\n".join(planned))

        def explain(job):
            return explain_cli_error(job.output)
        lab.check("Doc command as written", True, f"exit={doc.exit_code}; {explain(doc)}", informational=True)

        df = deep.findings()
        mine = [f for f in df or [] if f.check_id in custom_ids]
        lab.check("Deep scan (enrichment + --deep-analysis) completes and the custom gate blocks (exit 1)",
                  deep.exit_code == 1 and df is not None, f"exit={deep.exit_code}")
        lab.check("for_each expansion: C3 fails only for the public `assets` instance (resolved from prod.tfvars)",
                  {(f.check_id, f.resource) for f in mine if f.check_id == ids["c3_public"]}
                  == {(ids["c3_public"], 'aws_s3_bucket_public_access_block.this["assets"]')},
                  fmt_findings(mine, names))
        lab.check("Conditional resolved: C2 (versioning Enabled in prod) passes for every bucket",
                  not any(f.check_id == ids["c2_versioning"] for f in mine))
        lab.check("Provider defaults resolved: C1 (Owner via default_tags -> tags_all) passes for every bucket",
                  not any(f.check_id == ids["c1_owner"] for f in mine))

        # ---------------------------------------------------------------- checks: source mapping
        tf_src = (LABS / "t19" / "tf" / "main.tf").read_text().splitlines()

        def mapping(job):
            fs = [f for f in job.findings() or [] if f.check_id in custom_ids]
            ok = [f for f in fs if f.line_range and 0 < f.line_range[0] <= len(tf_src)
                  and tf_src[f.line_range[0] - 1].startswith("resource ")
                  and f.code_block.lstrip().startswith("resource")]
            detail = "\n".join(f"{f.resource} -> main.tf:{f.line_range[0]}-{f.line_range[-1]} "
                               f"({tf_src[f.line_range[0] - 1].strip()})" for f in ok)
            bad = "\n".join(f"{f.resource} -> {f.file_path}:{f.line_range} code_block={bool(f.code_block)}"
                            for f in fs if f not in ok)
            return fs and len(ok) == len(fs), "\n".join(x for x in (detail, bad) if x)

        ok, detail = mapping(enriched)
        lab.check("--repo-root-for-plan-enrichment maps plan findings (incl. for_each instances) to .tf blocks "
                  "and line numbers", ok, f"exit={enriched.exit_code}\n{detail}")
        ok, detail = mapping(deep)
        lab.check("--repo-root-for-plan-enrichment + --deep-analysis keeps the .tf source mapping "
                  "(command recommended by the use case)", ok,
                  detail + ("" if ok else "\n-> GAP: enabling --deep-analysis drops plan->source enrichment "
                                         "(cortexcli v0.111); raise with PANW / run enrichment without deep analysis"))

        dt = deep_true.findings()
        same = dt is not None and {(f.check_id, f.resource) for f in dt} == {(f.check_id, f.resource) for f in df or []}
        # `true` ends flag parsing: --repo-id/--branch/--output(-file-path) after it are discarded.
        # Depending on backend validation this either fails loudly (exit 2, "Input repo-id is
        # missing") or - worse - scans with 0 AppSec rules and exits 0: a silent gate bypass.
        silent_bypass = dt is None and deep_true.exit_code == 0
        lab.check("`--deep-analysis true` (space-separated, as in the doc)", True,
                  f"exit={deep_true.exit_code}; "
                  + ("same results as `--deep-analysis`" if same else
                     "SILENT GATE BYPASS: `true` ends flag parsing, every later flag (--repo-id, --output…) "
                     "is ignored; the scan ran with 0 AppSec rules, wrote no results.json and exited 0"
                     if silent_bypass else explain(deep_true)),
                  informational=True)

        po = plan_only.findings() or []
        po_mine = [f for f in po if f.check_id in custom_ids]
        lab.check("Without --repo-root-for-plan-enrichment findings point at tfplan.json, not .tf source", True,
                  "\n".join(sorted({f"{f.resource} -> {f.file_path}:{f.line_range} code_block="
                                    f"{f.code_block.strip()[:40]!r}" for f in po_mine})) or "(no custom findings)",
                  informational=True)

        # ---------------------------------------------------------------- checks: static baseline
        st = [f for f in static.findings() or [] if f.check_id in custom_ids]
        static_misses_assets = not any("assets" in f.resource for f in st)
        static_fp = sorted({f"{names[f.check_id]} on {f.resource}" for f in st
                            if f.check_id in (ids["c1_owner"], ids["c2_versioning"])})
        lab.check("Static .tf scan alone gives a different (wrong) answer than the plan scan",
                  static_misses_assets or static_fp,
                  f"misses the public `assets` bucket (false negative): {static_misses_assets}\n"
                  f"false positives on values only known in the plan: {static_fp or 'none'}\n"
                  f"static custom findings:\n{fmt_findings(st, names)}")

        lab.check("Scanner resource graph per scan (from the debug logs)", True,
                  "\n".join(f"{name:<24} {graph_stats(job.output)}"
                            for name, job in (("plan-deep-scan", deep), ("plan-enriched-scan", enriched),
                                              ("plan-scan-no-enrichment", plan_only), ("static-source-scan", static))),
                  informational=True)
    raise SystemExit(lab.report())


if __name__ == "__main__":
    main()
