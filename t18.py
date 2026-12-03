#!/usr/bin/env python3
"""T18: Can a scan connect Redis to diagnostics in a separate external module?"""
import json

from cortex_lab import DEBUG_ENV, LABS, Lab, fmt_findings, graph_stats, require_tools, scan_script

REPO_ID = "cortex-lab/t18-connected-resources"
LABEL = "t18_redis"
WORKSPACE = LABS / "t18" / "customer"
MONITORED = "module.monitored.azurerm_redis_cache.this"
UNMONITORED = "module.unmonitored.azurerm_redis_cache.this"
CONTROL = "azurerm_redis_cache.control"
DIAGNOSTICS = "module.diagnostics.azurerm_monitor_diagnostic_setting.main[0]"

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

PLAN_SCRIPT = """set -e
unset ARM_PROVIDER_ENHANCED_VALIDATION
python3 ../mock_azure_msi.py 18999 2> "$ARTIFACTS/mock-msi.log" &
MSI_PID=$!
trap 'kill "$MSI_PID"' EXIT
sleep 1
kill -0 "$MSI_PID"
export ARM_MSI_ENDPOINT="http://127.0.0.1:18999/metadata/identity/oauth2/token"
terraform init -input=false -no-color
cp .terraform/modules/modules.json "$ARTIFACTS/modules.json"
terraform plan -input=false -no-color -out="$ARTIFACTS/tfplan.binary"
terraform show -json "$ARTIFACTS/tfplan.binary" > "$ARTIFACTS/tfplan.json"
"""

CLI = "cortexcli --log --log-level debug code scan"
COMMON = ('--repo-id "$REPO_ID" --branch main --source CORTEX_CLI '
          '--output json --output-file-path "$ARTIFACTS/results.json"')
SOURCE_SETUP = """set -e
mkdir -p "$ARTIFACTS/source/redis"
cp main.tf "$ARTIFACTS/source/"
cp redis/main.tf "$ARTIFACTS/source/redis/"
cd "$ARTIFACTS/source"
set +e
"""
DOWNLOAD = '--download-external-modules'
PATH_FLAG = '--external-modules-download-path "$ARTIFACTS/downloaded-modules"'
ENRICH = '--repo-root-for-plan-enrichment "$CI_PROJECT_DIR"'

# Each source scan starts from a fresh copy without .terraform or downloaded modules.
SCANS = {
    "source-no-download": ("source", ""),
    "source-path-only": ("source", PATH_FLAG),
    "source-download-default": ("source", DOWNLOAD),
    "source-download-path": ("source", f"{DOWNLOAD} {PATH_FLAG}"),
    "source-download-path-deep": ("source", f"{DOWNLOAD} {PATH_FLAG} --deep-analysis"),
    "plan": ("plan", ""),
    "plan-enriched": ("plan", ENRICH),
    "plan-enriched-deep": ("plan", f"{ENRICH} --deep-analysis"),
    "plan-after-unknown": ("plan", "--eval-tf-plan-after-unknown"),
    "plan-enriched-deep-after-unknown": ("plan", f"{ENRICH} --deep-analysis --eval-tf-plan-after-unknown"),
    "plan-download-path-deep": ("plan", f"{ENRICH} --deep-analysis {DOWNLOAD} {PATH_FLAG}"),
}


def scan_command(kind: str, flags: str) -> str:
    target = ('--directory . --framework terraform' if kind == "source" else
              '--file "$PLAN_FILE" --framework terraformplan')
    return f"{CLI} {target} {flags} {COMMON}"


def main():
    require_tools("cortexcli", "terraform")
    lab = Lab("t18", "Redis diagnostics in a separate module",
              "Find a working scan configuration for a Redis cache and its sibling diagnostics module.",
              REPO_ID)
    with lab:
        lab.create_rule("diag", "Azure Redis Cache must have a diagnostic setting (connection)",
                        CONNECTION_RULE, [LABEL], severity="HIGH", category="LOGGING",
                        sub_category="DISABLED_OR_MISSING")
        lab.create_policy("builtin", "built-in rules advisory", block=False)
        lab.create_policy("custom", "connection rule gate", block=True, label=LABEL)
        rule_id = lab.rules["diag"]["id"]
        pipeline = lab.pipeline(WORKSPACE, {
            "REPO_ID": REPO_ID,
            "ARM_USE_MSI": "true", "ARM_USE_CLI": "false",
            "ARM_SUBSCRIPTION_ID": "00000000-0000-0000-0000-000000000000",
            "ARM_TENANT_ID": "00000000-0000-0000-0000-000000000000",
        })
        plan = pipeline.job("terraform-plan", PLAN_SCRIPT, stage="build", allow_failure=True)
        plan_file = plan.artifacts / "tfplan.json"
        if plan.exit_code != 0 or not plan_file.is_file():
            lab.check("Terraform initialized modules and produced a plan", False, plan.output[-3000:])
        else:
            data = json.loads(plan_file.read_text())
            addresses = {r["address"] for r in data["resource_changes"]}
            config = data["configuration"]["root_module"]["module_calls"]
            references = config["diagnostics"]["expressions"]["resource_id"]["references"]
            modules = json.loads((plan.artifacts / "modules.json").read_text())["Modules"]
            module_sources = [f'{m["Key"]}: {m["Source"]}' for m in modules]
            output_refs = config["monitored"]["module"]["outputs"]["id"]["expression"]["references"]
            lab.check("Plan contains the Redis caches and the external diagnostic setting",
                      {MONITORED, UNMONITORED, CONTROL, DIAGNOSTICS}.issubset(addresses)
                      and "module.monitored.id" in references
                      and "azurerm_redis_cache.this.id" in output_refs,
                      "\n".join(sorted(addresses)) + "\nresource_id references: " + repr(references)
                      + "\nmonitored module output references: " + repr(output_refs)
                      + "\ninitialized modules:\n" + "\n".join(module_sources))
            pipeline.env["PLAN_FILE"] = str(plan_file)
            for name, (kind, flags) in SCANS.items():
                job = pipeline.job(name, scan_script(scan_command(kind, flags),
                                                    pre=SOURCE_SETUP if kind == "source" else ""),
                                   stage="scan", allow_failure=True, env=DEBUG_ENV)
                findings = job.findings()
                if findings is None or job.exit_code not in (0, 1):
                    lab.check(f"{name}: scan produced usable results", False,
                              f"exit={job.exit_code}; results missing or scan failed\n{job.output[-1500:]}")
                    continue
                custom = [f for f in findings if f.check_id == rule_id]
                monitored = any(f.resource == MONITORED for f in custom)
                unmonitored = any(f.resource == UNMONITORED for f in custom)
                control = any(f.resource == CONTROL for f in custom)
                seen = {f.resource for f in findings if f.check_id == "APPSEC_AZURE_89"}
                seen_caches = {MONITORED, UNMONITORED, CONTROL}.issubset(seen)
                diag_seen = ("generate_asset_strong_id: module.diagnostics."
                             "azurerm_monitor_diagnostic_setting.main" in job.output)
                valid = unmonitored and not control and seen_caches and diag_seen
                downloads = job.artifacts / ("source/.external_modules" if name == "source-download-default"
                                             else "downloaded-modules")
                files = list(downloads.rglob("*.tf")) if downloads.exists() else []
                detail = (f"exit={job.exit_code}; monitored flagged={monitored}; "
                          f"unmonitored flagged={unmonitored}; control flagged={control}; "
                          f"built-in saw all caches={seen_caches}; diagnostics in asset log={diag_seen}; "
                          f"downloaded .tf files={len(files)}\n"
                          f"graph: {graph_stats(job.output)}\n"
                          + fmt_findings(custom))
                if kind == "source" and name.startswith("source-download"):
                    lab.check(f"{name}: external diagnostics module downloaded",
                              any("diagnostic-settings" in str(p) for p in files), detail)
                # Without downloading, the scanner has no external diagnostic source to evaluate.
                if name in ("source-no-download", "source-path-only"):
                    lab.check(f"{name}: baseline (external module not requested)", True, detail,
                              informational=True)
                else:
                    lab.check(f"{name}: monitored cache passes and unmonitored cache fails",
                              valid and not monitored, detail)
    raise SystemExit(lab.report())


if __name__ == "__main__":
    main()
