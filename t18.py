#!/usr/bin/env python3
"""[T18] Connected Terraform resources (TAC 04186936).

WHAT THIS LAB PROVES
    TAC 04186936 (RFE, previously PANWRFE-I-1429) claims: "Checkov/Cortex CLI is unable to scan
    nested modules, leading to false negatives on redis cache and an inability to discover
    relationships between redis cache and diagnostic settings". This lab separates the two
    symptoms and measures each one per scan mode, with debug logs captured as proof.

THE TERRAFORM SCENARIOS (labs/t18/)
    tf/        five Redis topologies built from local nested modules:
                 control      cache + diagnostic setting in the root module (direct reference)
                 bundle       cache + diagnostic setting together in ONE child module
                 parent       cache in a child module, diagnostic setting in the root (via output)
                 sibling      cache and diagnostic setting in SIBLING nested modules (TAC pattern)
                 unmonitored  nested cache with NO diagnostic setting + public network access ON
    external/  the same Redis+diagnostics pattern from the Terraform Registry
               (claranet/redis/azurerm, which nests claranet/diagnostic-settings/azurerm)

    `terraform plan` runs for real: labs/t18/mock_azure_msi.py mocks the Azure managed-identity
    token endpoint, so no Azure subscription is needed.

THE SCAN MATRIX
    Every topology is scanned in five modes (MODES below): plan / plan+enrichment /
    plan+enrichment+--deep-analysis / directory / directory+--deep-analysis.
    The external scenario is scanned both ways too: as a directory with
    --download-external-modules, and as a terraform plan (no download flag needed).

EXPECTED VERDICTS (cortexcli v0.111)
    - nested modules ARE scanned in every mode (no false negatives)   -> symptom 1 resolved
    - the cache<->diagnostic relationship is resolved ONLY when both resources are in the same
      module (plan scans) or same/parent module (directory scans); the sibling pattern is a
      false positive everywhere                                       -> symptom 2 is the gap

DEBUG EVIDENCE
    Every scan runs with `cortexcli --log --log-level debug` and LOG_LEVEL=DEBUG (the embedded
    checkov-based scanner). Each job saves:
      job.log             full scan output incl. scanner debug (graph vertices/edges, assets)
      wrapper-debug.log   the Go wrapper's --log file
    The checks mine job.log for `[TerraformLocalGraph] created N vertices/edges` to show how the
    resource graph differs between plan and directory scans.
"""
import json
from typing import NamedTuple

from cortex_lab import (DEBUG_ENV, Lab, LABS, explain_cli_error, fmt_findings, graph_stats,
                        require_tools, scan_script)

REPO_ID = "cortex-lab/t18-connected-resources"
LABEL = "t18_redis"
T18 = LABS / "t18"


# ==============================================================================================
# 1. Scenario definitions
# ==============================================================================================
class Topology(NamedTuple):
    """One Redis layout in labs/t18/tf; `prefix` identifies its resources in finding addresses."""
    prefix: str
    expect_flagged: bool  # should the connection rule flag it? (True only if truly unmonitored)


TOPOLOGIES = {
    "control": Topology("azurerm_redis_cache.control", False),
    "bundle": Topology("module.redis_bundle.", False),
    "parent": Topology("module.redis_parent_diag.", False),
    "sibling": Topology("module.platform.module.redis_monitored.", False),
    "unmonitored": Topology("module.platform.module.redis_unmonitored.", True),
}

# Shared flags for every scan: upload to the lab repo id + write JSON results into the job's
# artifacts directory.
COMMON = ('--repo-id "$REPO_ID" --branch "$BRANCH" --source CORTEX_CLI '
          '--output json --output-file-path "$ARTIFACTS/results.json"')

# `cortexcli --log --log-level debug` turns on the Go wrapper's debug log; LOG_LEVEL=DEBUG (set
# per job, see DEBUG_ENV) additionally unlocks the embedded scanner's checkov-style debug output.
CLI = "cortexcli --log --log-level debug code scan"
PLAN = f"{CLI} --file tfplan.json --framework terraformplan"
ENRICH = '--repo-root-for-plan-enrichment "$(pwd)"'
DIR = f"{CLI} --directory . --framework terraform"

# mode name -> scan command; plan-enriched-deep is the use case's recommended command
# (with the *correct* boolean syntax: `--deep-analysis`, never `--deep-analysis true`).
MODES = {
    "plan": f"{PLAN} {COMMON}",
    "plan-enriched": f"{PLAN} {ENRICH} {COMMON}",
    "plan-enriched-deep": f"{PLAN} {ENRICH} --deep-analysis {COMMON}",
    "directory": f"{DIR} {COMMON}",
    "directory-deep": f"{DIR} --deep-analysis {COMMON}",
}
RECOMMENDED = "plan-enriched-deep"

DEBUG_ENV = {"LOG_LEVEL": "DEBUG"}  # embedded scanner (checkov) debug logging

# The verbatim command from the customer-facing documentation. Kept untouched (including its
# broken `--deep-analysis true` syntax and the rejected `terraform_plan` framework name) so the
# lab records how it fails; informational only.
DOC_COMMAND = """cortexcli code scan \\
  --file tfplan.json \\
  --framework terraform_plan \\
  --repo-root-for-plan-enrichment "$(pwd)" \\
  --deep-analysis true
"""


# ==============================================================================================
# 2. Pipeline job scripts
# ==============================================================================================
def msi_plan_script(port: int, pre: str = "") -> str:
    """`terraform init+plan` against the mock Azure MSI endpoint; saves tfplan.json to artifacts."""
    return f"""{pre}python3 ../mock_azure_msi.py {port} 2> "$ARTIFACTS/mock-msi.log" &
MSI_PID=$!
trap 'kill $MSI_PID' EXIT
sleep 1
export ARM_MSI_ENDPOINT="http://127.0.0.1:{port}/metadata/identity/oauth2/token"
terraform init -input=false -no-color
terraform plan -input=false -no-color -out=tfplan.binary
terraform show -json tfplan.binary > tfplan.json
cp tfplan.json "$ARTIFACTS/"
"""


TERRAFORM_PLAN_LOCAL = msi_plan_script(18999)

# The external scenario needs azurerm v5 (required by claranet/redis), which removed the
# ARM_PROVIDER_ENHANCED_VALIDATION env var that the local scenario still sets for v4.
TERRAFORM_PLAN_EXTERNAL = msi_plan_script(18998, pre="cd ../external\nunset ARM_PROVIDER_ENHANCED_VALIDATION\n")

EXTERNAL_DIR_DEEP = scan_script(
    f"{DIR} --download-external-modules --deep-analysis {COMMON}",
    pre="cd ../external\nrm -rf .external_modules\n",
    post="""echo "--- downloaded external modules:"
find .external_modules -name '*.tf' -path '*claranet*' | sed 's#/[^/]*$##' | sort -u
""",
)


# ==============================================================================================
# 3. AppSec rule + policies (provisioned through the Cortex public API, torn down afterwards)
# ==============================================================================================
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


# ==============================================================================================
# 4. Interpreting scan results
# ==============================================================================================
class Verdict(NamedTuple):
    """What one scan said about one Redis topology."""
    connection_flagged: bool     # did OUR custom connection rule fire on this cache?
    builtin_check_ids: list[str]  # built-in (non-custom) rule ids that failed on this cache


def connection_verdicts(findings, rule_id: str) -> dict[str, Verdict]:
    """Reduce one scan's findings to a per-topology Verdict."""
    out = {}
    for name, topo in TOPOLOGIES.items():
        on_this_cache = [f for f in findings or []
                         if topo.prefix in f.resource and "azurerm_redis_cache" in f.resource]
        out[name] = Verdict(
            connection_flagged=any(f.check_id == rule_id for f in on_this_cache),
            builtin_check_ids=sorted({f.check_id for f in on_this_cache if not f.is_custom}),
        )
    return out


def raw_results(job) -> dict:
    """First report object of the job's results.json (empty dict if the scan produced none)."""
    path = job.artifacts / "results.json"
    if not path.exists() or path.stat().st_size == 0:
        return {}
    data = json.loads(path.read_text())
    return data[0] if isinstance(data, list) else data


# ==============================================================================================
# 5. The lab
# ==============================================================================================
def main():
    require_tools("cortexcli", "terraform")
    lab = Lab("t18", "Connected Terraform Resources",
              "Resolve relationships across resources in Terraform plans (Redis cache <-> diagnostic settings "
              "across nested modules) so findings are not missed (TAC 04186936).", REPO_ID)
    with lab:
        setup(lab)
        rule_id = lab.rules["diag"]["id"]
        rule_names = {rule_id: lab.rules["diag"]["name"]}

        # ---------------------------------------------------------------- pipeline
        pl = lab.pipeline(T18 / "tf", {
            "REPO_ID": REPO_ID, "BRANCH": "main",
            # azurerm provider auth via the mock MSI endpoint; see labs/t18/mock_azure_msi.py
            "ARM_USE_MSI": "true", "ARM_USE_CLI": "false",
            "ARM_PROVIDER_ENHANCED_VALIDATION": "false",  # azurerm v4 (local scenario) only
            "ARM_SUBSCRIPTION_ID": "00000000-0000-0000-0000-000000000000",
            "ARM_TENANT_ID": "00000000-0000-0000-0000-000000000000",
        })

        tf = pl.job("terraform-plan", TERRAFORM_PLAN_LOCAL, stage="build")
        plan_file = T18 / "tf" / "tfplan.json"
        if tf.exit_code != 0 or not plan_file.exists():
            lab.check("terraform plan produced tfplan.json", False, tf.output[-2000:])
            raise SystemExit(lab.report())

        doc = pl.job("doc-command", DOC_COMMAND, stage="scan", allow_failure=True)
        jobs = {mode: pl.job(f"scan-{mode}", scan_script(cmd), stage="scan", allow_failure=True, env=DEBUG_ENV)
                for mode, cmd in MODES.items()}

        # External registry module, two ways: directory scan (needs --download-external-modules)
        # and plan scan (terraform init already resolved the modules; no download flag needed).
        ext_dir = pl.job("external-dir-scan-deep", EXTERNAL_DIR_DEEP, stage="scan",
                         allow_failure=True, env=DEBUG_ENV)
        ext_tf = pl.job("external-terraform-plan", TERRAFORM_PLAN_EXTERNAL, stage="build", allow_failure=True)
        ext_plan = pl.job("external-scan-plan-enriched-deep",
                          scan_script(f"{PLAN} {ENRICH} --deep-analysis {COMMON}", pre="cd ../external\n"),
                          stage="scan", allow_failure=True, env=DEBUG_ENV)

        # ---------------------------------------------------------------- checks: the plan itself
        planned = [r["address"] for r in json.loads(plan_file.read_text())["resource_changes"]]
        lab.check("terraform plan (azurerm, mocked MSI auth) contains all five Redis topologies",
                  all(any(t.prefix in a and "azurerm_redis_cache" in a for a in planned)
                      for t in TOPOLOGIES.values()),
                  "\n".join(planned))
        lab.check("Doc command as written", True, f"exit={doc.exit_code}; {explain_cli_error(doc.output)}",
                  informational=True)

        verdict = {mode: connection_verdicts(job.findings(), rule_id) for mode, job in jobs.items()}
        rec, rec_job = verdict[RECOMMENDED], jobs[RECOMMENDED]

        # ------------------------------------------- TAC symptom 1: are nested modules scanned?
        lab.check("Nested modules are scanned: built-in Redis rules see values passed through nested-module "
                  "variables (APPSEC_AZURE_89 public network access fires on the nested `unmonitored` cache only) "
                  "in every scan mode -> no false negatives",
                  all("APPSEC_AZURE_89" in verdict[m]["unmonitored"].builtin_check_ids
                      and not any("APPSEC_AZURE_89" in verdict[m][t].builtin_check_ids
                                  for t in TOPOLOGIES if t != "unmonitored")
                      for m in MODES),
                  "\n".join(f"{m:<20} built-ins on unmonitored: {verdict[m]['unmonitored'].builtin_check_ids}"
                            for m in MODES))

        # --------------------------------- TAC symptom 2: cache <-> diagnostic setting relationship
        lab.check("Control: same-module Redis + diagnostic setting is connected (rule definition is correct)",
                  rec_job.findings() is not None
                  and not rec["control"].connection_flagged and not rec["bundle"].connection_flagged)
        lab.check("Redis WITHOUT a diagnostic setting is flagged and blocks (exit 1)",
                  rec["unmonitored"].connection_flagged and rec_job.exit_code == 1,
                  f"exit={rec_job.exit_code}\n"
                  + fmt_findings([f for f in rec_job.findings() or [] if f.check_id == rule_id], rule_names))
        lab.check("Relationship across a parent -> child module boundary (diagnostic setting in root, Redis in "
                  "child module, linked via module output) is resolved in the recommended plan scan",
                  not rec["parent"].connection_flagged,
                  "" if not rec["parent"].connection_flagged
                  else "-> GAP: false positive in plan scans (resolved in directory scans)")
        lab.check("Relationship across SIBLING nested modules (TAC 04186936 pattern) is resolved in the "
                  "recommended plan scan", not rec["sibling"].connection_flagged,
                  "" if not rec["sibling"].connection_flagged
                  else "-> GAP: false positive in every scan mode, with or without --deep-analysis")

        # Both sibling resources ARE scanned; only the edge between them is missing. Evidence:
        # the diag setting is in the scanner's input (tfplan.json) and in its debug asset log,
        # yet the connection rule still flags the sibling cache -> graph-edge gap, not discovery.
        sibling_diag = "module.platform.module.redis_diagnostics.azurerm_monitor_diagnostic_setting.this"
        sibling_cache = "module.platform.module.redis_monitored.azurerm_redis_cache.this"
        lab.check("Sibling false positive is a RELATIONSHIP gap, not a scanning gap", True,
                  f"sibling diag setting in the scanned plan: {sibling_diag in planned}\n"
                  f"debug log mentions the sibling cache: {sibling_cache in rec_job.output}\n"
                  f"debug log mentions the sibling diag setting: {sibling_diag in rec_job.output}\n"
                  f"connection rule still flags the sibling cache: {rec['sibling'].connection_flagged}",
                  informational=True)

        # ------------------------------------------------- matrix + graph shape + --deep-analysis
        header = f"{'mode':<20}" + "".join(f"{t:>13}" for t in TOPOLOGIES)
        matrix = [header]
        for mode in MODES:
            cells = []
            for name, topo in TOPOLOGIES.items():
                flagged = verdict[mode][name].connection_flagged
                cells.append(("flagged" if flagged else "connected")
                             + (" OK" if flagged == topo.expect_flagged else " XX"))
            matrix.append(f"{mode:<20}" + "".join(f"{c:>13}" for c in cells))
        lab.check("Connection-rule matrix (OK = correct, XX = wrong verdict)", True, "\n".join(matrix),
                  informational=True)

        lab.check("Scanner resource graph per mode (from the debug logs: plan scans build a much smaller "
                  "graph than directory scans - fewer vertices/edges means fewer places a relationship "
                  "can be resolved)", True,
                  "\n".join(f"{m:<20} {graph_stats(j.output)}" for m, j in jobs.items()),
                  informational=True)

        lab.check("Scanner reports NO parsing errors and no 'unresolved reference' findings: the missed "
                  "relationship is silent (nothing in results.json flags it)", True,
                  "\n".join(f"{m:<20} parsing_errors={((raw_results(j).get('results') or {}).get('parsing_errors'))!r}"
                            for m, j in jobs.items()),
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

        # ------------------------------------------------------- external registry modules
        ext_findings = ext_dir.findings() or []
        downloads_dir = T18 / "external" / ".external_modules"
        downloaded = (sorted({str(p.parent.relative_to(downloads_dir)) for p in downloads_dir.rglob("*.tf")})
                      if downloads_dir.exists() else [])
        lab.check("--download-external-modules fetches the registry module and its nested external module",
                  any("claranet" in x and "redis" in x for x in downloaded)
                  and any("diagnostic-settings" in x for x in downloaded),
                  "\n".join(downloaded[:10]) or "(nothing downloaded)")
        redis_ext = [f for f in ext_findings if "redis" in f.resource.lower() or "redis" in f.file_path.lower()]
        lab.check("Resources defined inside the downloaded external modules are scanned (directory scan)",
                  bool(redis_ext), f"exit={ext_dir.exit_code}; {len(ext_findings)} findings, {len(redis_ext)} on "
                  "Redis resources\n"
                  + "\n".join(sorted({f"{f.check_id} {f.resource} {f.file_path}" for f in redis_ext})[:8]))
        ext_conn_dir = [f for f in ext_findings if f.check_id == rule_id]
        lab.check("External module, directory scan: Redis <-> diagnostic setting wired inside the registry "
                  "module", True,
                  "connection rule did not flag the external Redis (connected)" if not ext_conn_dir else
                  "connection rule flagged:\n" + fmt_findings(ext_conn_dir, rule_names),
                  informational=True)

        # Plan route: terraform init resolves the registry modules itself, so the plan contains
        # their resources and a plan scan needs NO --download-external-modules at all.
        ext_plan_file = T18 / "external" / "tfplan.json"
        ext_planned = ([r["address"] for r in json.loads(ext_plan_file.read_text())["resource_changes"]]
                       if ext_plan_file.exists() else [])
        lab.check("terraform plan of the external scenario contains the registry module's resources "
                  "(including the nested module) - no download flag involved",
                  any("module.redis_external." in a and "azurerm_redis_cache" in a for a in ext_planned)
                  and any("module.diagnostics." in a and "azurerm_monitor_diagnostic_setting" in a
                          for a in ext_planned),
                  "\n".join(ext_planned) or f"(no plan produced; exit={ext_tf.exit_code})")
        ext_plan_findings = ext_plan.findings() or []
        ext_plan_redis = [f for f in ext_plan_findings if "module.redis_external." in f.resource]
        lab.check("Plan scan sees the external modules' resources WITHOUT --download-external-modules",
                  bool(ext_plan_redis),
                  f"exit={ext_plan.exit_code}; {len(ext_plan_findings)} findings, {len(ext_plan_redis)} on "
                  "external-module resources\n"
                  + "\n".join(sorted({f"{f.check_id} {f.resource}" for f in ext_plan_redis})[:8]))
        ext_conn_plan = [f for f in ext_plan_findings if f.check_id == rule_id]
        lab.check("External module, plan scan: connection-rule verdict on the external Redis (the diagnostic "
                  "setting lives in a nested child module -> same cross-module limitation as `parent`)", True,
                  "connection rule did not flag the external Redis (connected)" if not ext_conn_plan else
                  "connection rule flagged (false positive):\n" + fmt_findings(ext_conn_plan, rule_names),
                  informational=True)
    raise SystemExit(lab.report())


if __name__ == "__main__":
    main()
