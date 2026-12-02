#!/usr/bin/env python3
"""[T18] Connected Terraform resources (TAC 04186936).

Requirement: resolve relationships across resources in Terraform plans (Azure Redis Cache <-> diagnostic
settings across nested modules) so findings are not missed.
TAC 04186936 (RFE, previously PANWRFE-I-1429): "Checkov/Cortex CLI is unable to scan nested modules, leading to
false negatives on redis cache and an inability to discover relationships between redis cache and diagnostic
settings".

Lab setup (Cortex public API):
  * custom IaC *connection* rule (label t18_redis): every azurerm_redis_cache must be connected to an
    azurerm_monitor_diagnostic_setting
  * AppSec policy "built-in advisory" (report) + "custom gate" label t18_redis (block), scoped to the lab repo

Terraform (labs/t18/tf) - five Redis topologies; `terraform plan` runs for real against a local mock of the
Azure managed-identity token endpoint (labs/t18/mock_azure_msi.py), so no Azure subscription is needed:
  control      azurerm_redis_cache.control + diagnostic setting, same (root) module
  bundle       module.redis_bundle: cache + diagnostic setting inside ONE child module
  parent       module.redis_parent_diag (cache) + root diagnostic setting via module output
  sibling      module.platform.{redis_monitored, redis_diagnostics}: sibling modules (the TAC pattern)
  unmonitored  module.platform.redis_unmonitored: no diagnostic setting, public network access ON

Mock pipeline: terraform-plan, doc-command (verbatim, informational), then every topology is scanned in
every mode (plan / plan+enrichment / plan+enrichment+--deep-analysis / directory / directory+--deep-analysis),
plus an external registry module scan with --download-external-modules.
"""
import json

from cortex_lab import Lab, LABS, explain_cli_error, fmt_findings, require_tools

REPO_ID = "cortex-lab/t18-connected-resources"
LABEL = "t18_redis"

# topology -> resource address match; expected connection-rule verdict (True = should be flagged)
TOPOLOGIES = {
    "control": ("azurerm_redis_cache.control", False),
    "bundle": ("module.redis_bundle.", False),
    "parent": ("module.redis_parent_diag.", False),
    "sibling": ("module.platform.module.redis_monitored.", False),
    "unmonitored": ("module.platform.module.redis_unmonitored.", True),
}

TERRAFORM = """python3 ../mock_azure_msi.py 18999 2> "$ARTIFACTS/mock-msi.log" &
MSI_PID=$!
trap 'kill $MSI_PID' EXIT
sleep 1
terraform init -input=false -no-color
terraform plan -input=false -no-color -out=tfplan.binary
terraform show -json tfplan.binary > tfplan.json
cp tfplan.json "$ARTIFACTS/"
"""

COMMON = ('--repo-id "$REPO_ID" --branch "$BRANCH" --source CORTEX_CLI '
          '--output json --output-file-path "$ARTIFACTS/results.json"')

DOC_COMMAND = """cortexcli code scan \\
  --file tfplan.json \\
  --framework terraform_plan \\
  --repo-root-for-plan-enrichment "$(pwd)" \\
  --deep-analysis true
"""

PLAN = "cortexcli code scan --file tfplan.json --framework terraformplan"
ENRICH = '--repo-root-for-plan-enrichment "$(pwd)"'
DIR = "cortexcli code scan --directory . --framework terraform"
# mode -> command; plan-enriched-deep is the use case's recommendation (with correct boolean syntax)
MODES = {
    "plan": f"{PLAN} {COMMON}",
    "plan-enriched": f"{PLAN} {ENRICH} {COMMON}",
    "plan-enriched-deep": f"{PLAN} {ENRICH} --deep-analysis {COMMON}",
    "directory": f"{DIR} {COMMON}",
    "directory-deep": f"{DIR} --deep-analysis {COMMON}",
}
RECOMMENDED = "plan-enriched-deep"

EXTERNAL_DEEP = f"""cd ../external
rm -rf .external_modules
cortexcli code scan --directory . --framework terraform --download-external-modules --deep-analysis {COMMON}
echo "--- downloaded external modules:"
find .external_modules -name '*.tf' -path '*claranet*' | sed 's#/[^/]*$##' | sort -u
"""

CONNECTION_RULE = """definition:
  and:
    - cond_type: filter
      attribute: resource_type
      value:
        - azurerm_redis_cache
      operator: within
    - cond_type: connection
      resource_types:
        - azurerm_redis_cache
      connected_resource_types:
        - azurerm_monitor_diagnostic_setting
      operator: exists
"""


def setup(lab: Lab):
    print("\nProvisioning AppSec rules and policies")
    lab.create_rule("diag", "Azure Redis Cache must have a diagnostic setting (connection)", CONNECTION_RULE,
                    [LABEL], severity="HIGH", category="LOGGING", sub_category="DISABLED_OR_MISSING")
    lab.create_policy("builtin", "built-in rules advisory (CLI report only)", block=False, report=True)
    lab.create_policy("custom", f"custom rules gate label={LABEL} (block CI)", block=True, report=True, label=LABEL)


def verdicts(findings, rule_id):
    """topology -> (connection rule flagged?, built-in rule ids failing on that cache)"""
    out = {}
    for topo, (match, _) in TOPOLOGIES.items():
        on = [f for f in findings or [] if match in f.resource and "azurerm_redis_cache" in f.resource]
        out[topo] = (any(f.check_id == rule_id for f in on), sorted({f.check_id for f in on if not f.is_custom}))
    return out


def main():
    require_tools("cortexcli", "terraform")
    lab = Lab("t18", "Connected Terraform Resources",
              "Resolve relationships across resources in Terraform plans (Redis cache <-> diagnostic settings "
              "across nested modules) so findings are not missed (TAC 04186936).", REPO_ID)
    with lab:
        setup(lab)
        rule_id = lab.rules["diag"]["id"]
        names = {rule_id: lab.rules["diag"]["name"]}

        pl = lab.pipeline(LABS / "t18" / "tf", {
            "REPO_ID": REPO_ID, "BRANCH": "main",
            "ARM_USE_MSI": "true", "ARM_USE_CLI": "false",
            "ARM_MSI_ENDPOINT": "http://127.0.0.1:18999/metadata/identity/oauth2/token",
            "ARM_PROVIDER_ENHANCED_VALIDATION": "false",
            "ARM_SUBSCRIPTION_ID": "00000000-0000-0000-0000-000000000000",
            "ARM_TENANT_ID": "00000000-0000-0000-0000-000000000000",
        })
        tf = pl.job("terraform-plan", TERRAFORM, stage="build")
        plan_file = LABS / "t18" / "tf" / "tfplan.json"
        if tf.exit_code != 0 or not plan_file.exists():
            lab.check("terraform plan produced tfplan.json", False, tf.output[-2000:])
            raise SystemExit(lab.report())

        doc = pl.job("doc-command", DOC_COMMAND, stage="scan", allow_failure=True)
        jobs = {m: pl.job(f"scan-{m}", cmd, stage="scan", allow_failure=True) for m, cmd in MODES.items()}
        external = pl.job("external-modules-deep-scan", EXTERNAL_DEEP, stage="scan", allow_failure=True)

        # ---------------------------------------------------------------- assertions
        planned = [r["address"] for r in json.loads(plan_file.read_text())["resource_changes"]]
        lab.check("terraform plan (azurerm, mocked MSI auth) contains all five Redis topologies",
                  all(any(m in a and "azurerm_redis_cache" in a for a in planned) for m, _ in TOPOLOGIES.values()),
                  "\n".join(planned))
        lab.check("Doc command as written", True, f"exit={doc.exit_code}; {explain_cli_error(doc.output)}",
                  informational=True)

        v = {m: verdicts(j.findings(), rule_id) for m, j in jobs.items()}
        rec, rec_job = v[RECOMMENDED], jobs[RECOMMENDED]

        # Symptom 1 of the TAC: nested modules not scanned / false negatives on Redis
        lab.check("Nested modules are scanned: built-in Redis rules see values passed through nested-module "
                  "variables (APPSEC_AZURE_89 public network access fires on the nested `unmonitored` cache only) "
                  "in every scan mode -> no false negatives",
                  all("APPSEC_AZURE_89" in v[m]["unmonitored"][1]
                      and not any("APPSEC_AZURE_89" in v[m][t][1] for t in TOPOLOGIES if t != "unmonitored")
                      for m in MODES),
                  "\n".join(f"{m:<20} built-ins on unmonitored: {v[m]['unmonitored'][1]}" for m in MODES))

        # Symptom 2 of the TAC: relationships Redis <-> diagnostic settings
        lab.check("Control: same-module Redis + diagnostic setting is connected (rule definition is correct)",
                  rec_job.findings() is not None and not rec["control"][0] and not rec["bundle"][0])
        lab.check("Redis WITHOUT a diagnostic setting is flagged and blocks (exit 1)",
                  rec["unmonitored"][0] and rec_job.exit_code == 1,
                  f"exit={rec_job.exit_code}\n"
                  + fmt_findings([f for f in rec_job.findings() or [] if f.check_id == rule_id], names))
        lab.check("Relationship across a parent -> child module boundary (diagnostic setting in root, Redis in "
                  "child module, linked via module output) is resolved in the recommended plan scan",
                  not rec["parent"][0],
                  "" if not rec["parent"][0] else "-> GAP: false positive in plan scans (resolved in directory scans)")
        lab.check("Relationship across SIBLING nested modules (TAC 04186936 pattern) is resolved in the "
                  "recommended plan scan", not rec["sibling"][0],
                  "" if not rec["sibling"][0] else "-> GAP: false positive in every scan mode, with or without "
                                                    "--deep-analysis")

        # Matrix + effect of --deep-analysis
        header = f"{'mode':<20}" + "".join(f"{t:>13}" for t in TOPOLOGIES)
        lines = [header]
        for m in MODES:
            cells = []
            for t, (_, expect_flag) in TOPOLOGIES.items():
                flagged = v[m][t][0]
                cells.append(("flagged" if flagged else "connected") + (" OK" if flagged == expect_flag else " XX"))
            lines.append(f"{m:<20}" + "".join(f"{c:>13}" for c in cells))
        lab.check("Connection-rule matrix (OK = correct, XX = wrong verdict)", True, "\n".join(lines),
                  informational=True)

        def keyset(job):
            return {(f.check_id, f.resource) for f in job.findings() or []}
        same_plan = keyset(jobs["plan-enriched"]) == keyset(jobs["plan-enriched-deep"])
        same_dir = keyset(jobs["directory"]) == keyset(jobs["directory-deep"])

        def mapped(job):
            fs = job.findings() or []
            return f"{sum(1 for f in fs if f.line_range and f.line_range != [0, 0])}/{len(fs)}"
        lab.check("Effect of `--deep-analysis` (used correctly, no value)", True,
                  f"plan scan findings identical with/without --deep-analysis: {same_plan}\n"
                  f"directory scan findings identical with/without --deep-analysis: {same_dir}\n"
                  f".tf source mapping, plan-enriched: {mapped(jobs['plan-enriched'])}, "
                  f"plan-enriched-deep: {mapped(jobs['plan-enriched-deep'])}",
                  informational=True)

        ef = external.findings() or []
        ext_dir = LABS / "t18" / "external" / ".external_modules"
        downloaded = sorted({str(p.parent.relative_to(ext_dir)) for p in ext_dir.rglob("*.tf")}) if ext_dir.exists() else []
        lab.check("--download-external-modules fetches the registry module and its nested external module",
                  any("claranet" in x and "redis" in x for x in downloaded)
                  and any("diagnostic-settings" in x for x in downloaded),
                  "\n".join(downloaded[:10]) or "(nothing downloaded)")
        redis_ext = [f for f in ef if "redis" in f.resource.lower() or "redis" in f.file_path.lower()]
        lab.check("Resources defined inside the downloaded external modules are scanned",
                  bool(redis_ext), f"exit={external.exit_code}; {len(ef)} findings, {len(redis_ext)} on Redis "
                  f"resources\n" + "\n".join(sorted({f"{f.check_id} {f.resource} {f.file_path}" for f in redis_ext})[:8]))
        ext_conn = [f for f in ef if f.check_id == rule_id]
        lab.check("External module: Redis <-> diagnostic setting wired inside the registry module", True,
                  "connection rule did not flag the external Redis (connected)" if not ext_conn else
                  "connection rule flagged:\n" + fmt_findings(ext_conn, names),
                  informational=True)
    raise SystemExit(lab.report())


if __name__ == "__main__":
    main()
