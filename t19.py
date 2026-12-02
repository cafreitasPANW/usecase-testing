#!/usr/bin/env python3
"""[T19] Terraform plan deep scan.

Requirement: scan tfplan.json together with the Terraform source so findings reflect resolved plan values
(variables from -var-file, for_each expansions, conditionals, provider default_tags) and map back to .tf lines.

Lab setup (Cortex public API):
  * 3 custom IaC rules labelled `t19_plan` whose outcome depends on values only known in the plan:
      C1 aws_s3_bucket tags_all.Owner exists                 (provider default_tags)
      C2 aws_s3_bucket_versioning status == Enabled          (prod conditional via prod.tfvars)
      C3 aws_s3_bucket_public_access_block block_public_acls (for_each from prod.tfvars; "assets" is public)
  * AppSec policy "built-in advisory" (report) + "custom gate" label t19_plan (block), scoped to the lab repo.

Mock pipeline (workspace labs/t19/tf), following the use-case CI/CD implementation:
  terraform init / plan -var-file=prod.tfvars / show -json
  doc-command            the exact command from the use-case doc (informational)
  plan-deep-scan         corrected command: --framework terraformplan, --deep-analysis, plan enrichment
  plan-enriched-scan     same without --deep-analysis (source mapping comparison)
  plan-scan-no-enrichment / static-source-scan   baselines that show what the deep scan adds
"""
from cortex_lab import Lab, LABS, explain_cli_error, fmt_findings, require_tools

OWNER, NAME = "cortex-lab", "t19-plan-deep-scan"
REPO_ID = f"{OWNER}/{NAME}"
LABEL = "t19_plan"

TERRAFORM = """terraform init -input=false -no-color
terraform plan -input=false -no-color -var-file=prod.tfvars -out=tfplan.binary
terraform show -json tfplan.binary > tfplan.json
cp tfplan.json "$ARTIFACTS/"
"""

# Verbatim from the use-case document (step 3).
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

# Same command with the two corrections cortexcli v0.111 needs: `terraformplan` and boolean flag syntax.
DEEP_SCAN = """cortexcli \\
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

PLAN_ONLY = ('cortexcli code scan --file tfplan.json --framework terraformplan '
             '--repo-id "${CI_REPO_OWNER}/${CI_REPO_NAME}" --branch "${CI_COMMIT_BRANCH}" --source CORTEX_CLI '
             '--output json --output-file-path "$ARTIFACTS/results.json"')

STATIC = ('cortexcli code scan --directory . --framework terraform '
          '--repo-id "${CI_REPO_OWNER}/${CI_REPO_NAME}" --branch "${CI_COMMIT_BRANCH}" --source CORTEX_CLI '
          '--output json --output-file-path "$ARTIFACTS/results.json"')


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

        pl = lab.pipeline(LABS / "t19" / "tf", {
            "CI_REPO_OWNER": OWNER, "CI_REPO_NAME": NAME, "CI_COMMIT_BRANCH": "main",
            "AWS_ACCESS_KEY_ID": "mock-access-key", "AWS_SECRET_ACCESS_KEY": "mock-secret-key",
        })
        tf = pl.job("terraform-plan", TERRAFORM, stage="build")
        if tf.exit_code != 0:
            lab.check("terraform plan produced tfplan.json", False, tf.output[-2000:])
            raise SystemExit(lab.report())

        doc = pl.job("doc-command", DOC_COMMAND, stage="scan", allow_failure=True)
        deep = pl.job("plan-deep-scan", DEEP_SCAN, stage="scan", allow_failure=True)
        enriched = pl.job("plan-enriched-scan", ENRICHED_SCAN, stage="scan", allow_failure=True)
        deep_true = pl.job("plan-deep-scan-space-true", DEEP_SCAN_SPACE_TRUE, stage="scan", allow_failure=True)
        plan_only = pl.job("plan-scan-no-enrichment", PLAN_ONLY, stage="compare", allow_failure=True)
        static = pl.job("static-source-scan", STATIC, stage="compare", allow_failure=True)

        # ---------------------------------------------------------------- assertions
        import json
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
        lab.check("`--deep-analysis true` (space-separated, as in the doc)", True,
                  f"exit={deep_true.exit_code}; " + ("same results as `--deep-analysis`" if same else explain(deep_true)),
                  informational=True)

        po = plan_only.findings() or []
        po_mine = [f for f in po if f.check_id in custom_ids]
        lab.check("Without --repo-root-for-plan-enrichment findings point at tfplan.json, not .tf source", True,
                  "\n".join(sorted({f"{f.resource} -> {f.file_path}:{f.line_range} code_block="
                                    f"{f.code_block.strip()[:40]!r}" for f in po_mine})) or "(no custom findings)",
                  informational=True)

        st = [f for f in static.findings() or [] if f.check_id in custom_ids]
        static_misses_assets = not any("assets" in f.resource for f in st)
        static_fp = sorted({f"{names[f.check_id]} on {f.resource}" for f in st
                            if f.check_id in (ids["c1_owner"], ids["c2_versioning"])})
        lab.check("Static .tf scan alone gives a different (wrong) answer than the plan scan",
                  static_misses_assets or static_fp,
                  f"misses the public `assets` bucket (false negative): {static_misses_assets}\n"
                  f"false positives on values only known in the plan: {static_fp or 'none'}\n"
                  f"static custom findings:\n{fmt_findings(st, names)}")
    raise SystemExit(lab.report())


if __name__ == "__main__":
    main()
