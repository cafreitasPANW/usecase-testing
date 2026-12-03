# T18: Redis diagnostics in a separate module

## Customer question

Can Cortex CLI recognize a diagnostic setting attached to a Redis cache when they are defined in
separate Terraform modules? In particular, do external-module download flags, plan enrichment,
deep analysis, or unknown-value handling make the connection rule work?

## The lab

The project in [labs/t18/customer](labs/t18/customer) contains:

```text
root
├── module.monitored              Redis cache ── output id ─────┐
├── module.diagnostics            external diagnostic module ◄──┘
├── module.unmonitored            Redis cache, no diagnostics
└── control                       Redis and diagnostics in the root module
```

The diagnostics module is `claranet/diagnostic-settings/azurerm` version `9.0.1`. Its `resource_id`
input is `module.monitored.id`. The other Redis module has no diagnostic setting. The root control
uses a direct reference and should pass the same connection rule. All three caches deliberately
enable public network access, so built-in rule `APPSEC_AZURE_89` gives independent evidence that
the scanner examined each cache. This is a test fixture, not a deployment recommendation.

The lab creates a temporary custom AppSec connection rule requiring a diagnostic setting for
`azurerm_redis_cache`, plus advisory and blocking CI policies. It runs a real `terraform init` and
`terraform plan` using a local mock Azure identity endpoint. **It does not apply the plan or create
Azure resources**, but it does contact the real Cortex tenant and uploads scans. Registry and
provider downloads require network access. The lab normally removes its rule and policies after
the run; `--keep` leaves them in the tenant.

## Run and interpret

```bash
# Configure cortex.env from cortex.env.example first. Do not share credentials or raw logs.
python3 t18.py
python3 t18.py -v          # detailed logs
python3 t18.py --cleanup-only
```

Each source scan uses a fresh source copy so downloaded modules from another run cannot affect the
baseline. Each plan scan uses the JSON output of the same Terraform plan. Scans have wrapper and
scanner debug logging enabled. Expect the lab to return nonzero when a required verdict fails.

Correct behavior is:

| Resource | Expected connection-rule finding |
|---|---|
| `module.monitored.azurerm_redis_cache.this` | None: diagnostics are attached |
| `module.unmonitored.azurerm_redis_cache.this` | Finding: no diagnostics |
| `azurerm_redis_cache.control` | None: direct diagnostic reference |

The lab checks the negative and direct-reference controls, the built-in findings on all three
caches, and the diagnostic resource's presence in the scanner asset log. No finding alone does
not prove the rule was evaluated. An exit code of 1 in these scans is expected when a finding
blocks; inspect the findings and job log rather than using the exit code alone.

## What each job tests

The pipeline runs one preparation job followed by eleven scan jobs. All scan jobs use the same
connection rule, repo ID, JSON output and debug logging. The difference is **what the scanner
reads and which options it receives**:

- **Source scans** use `--directory . --framework terraform` on a fresh copy of the `.tf` files.
  External module code is available to the scanner only when the job downloads it.
- **Plan scans** use `--file <tfplan.json> --framework terraformplan`. Terraform has already
  initialized the modules and expanded their resources into that plan. Values computed only at
  apply time, such as the diagnostic setting's target ID in this fixture, can still be unknown.

| Job | What it does or adds | Question it answers |
|---|---|---|
| `terraform-plan` | Runs `terraform init`, `plan` and `show -json`; saves `modules.json` and `tfplan.json`. | Did Terraform initialize the external module, and does the plan contain both resources and their configuration reference? This is preparation, not a Cortex scan. |
| `source-no-download` | Scans source without external-module download flags. | Baseline: what happens when the source scanner has no external diagnostic module code? |
| `source-path-only` | Adds `--external-modules-download-path`, but not the download flag. | Does choosing a path alone fetch the module? In this run, no. |
| `source-download-default` | Adds `--download-external-modules`; uses the default `.external_modules` location. | Does fetching the module make its diagnostic resource visible and fix the connection? |
| `source-download-path` | Adds both `--download-external-modules` and `--external-modules-download-path`. | Does explicitly choosing the download location change the verdict compared with the default path? |
| `source-download-path-deep` | Adds `--deep-analysis` to the preceding source scan. | Does deep analysis change the relationship verdict when the module is downloaded? |
| `plan` | Scans the JSON plan without enrichment or other tested flags. | Baseline: does scanning Terraform's expanded plan identify the connection? |
| `plan-enriched` | Adds `--repo-root-for-plan-enrichment`. | Does mapping findings back to source also change the relationship verdict? |
| `plan-enriched-deep` | Adds `--deep-analysis` to the enriched plan scan. | Does deep analysis improve the relationship verdict when source enrichment is enabled? |
| `plan-after-unknown` | Adds `--eval-tf-plan-after-unknown` to the plain plan scan. | Does treating unknown plan attributes as set change the verdict? This does **not** make their actual values known. |
| `plan-enriched-deep-after-unknown` | Combines enrichment, deep analysis and unknown-value handling. | Does combining those options change the verdict? |
| `plan-download-path-deep` | Combines enrichment and deep analysis with both external-module download flags. | Do download flags help when scanning a plan that already contains the external resources? |

`--download-external-modules` requests external Terraform module downloads;
`--external-modules-download-path` only chooses their destination. Enrichment is for source
mapping, while `--eval-tf-plan-after-unknown` changes how unknown plan attributes are treated.
These options address different problems; none guarantees that a connection rule will link two
resources. The next table shows what happened for each combination in this lab.

[Cortex CLI command reference](https://cortex-docs.paloaltonetworks.com/cortex-cloud-runtime-security/cortex-cli/cortex-cli-for-code-security/cortex-cli-cortex-cloud-application-security-command-line-reference)

## Observed results

On **2026-12-03**, with Cortex CLI **0.111.0** and Terraform **1.17.2**, pipeline
`1796320040` produced the following results. This conclusion applies to this fixture and the
tested versions, not every possible Terraform layout.

### How to read the columns

| Column | What “Yes” means | What we want |
|---|---|---|
| **Diagnostic module seen in asset log** | The scanner's debug log mentions the external module's diagnostic-setting resource. It shows the resource was seen, **not** that the scanner connected it to Redis. | Yes, for scans that include the module. |
| **Monitored flagged** | The connection rule reported the Redis cache that **does** have a diagnostic setting. | **No**: a Yes is a false positive for this fixture. |
| **Unmonitored flagged** | The connection rule reported the Redis cache that **does not** have a diagnostic setting. | **Yes**: this is a real violation and a negative control. |
| **Direct control flagged** | The connection rule reported the cache whose diagnostic setting directly references it in the root module. | **No**: this positive control checks whether a direct connection can pass. |

For example, the `source-download-path` row reads **Yes / Yes / Yes / No**: the scanner saw
the diagnostic resource, incorrectly flagged the monitored cache, correctly flagged the
unmonitored cache, and did not flag the direct-reference control.

| Job | Diagnostic module seen in asset log | Monitored flagged | Unmonitored flagged | Direct control flagged |
|---|---:|---:|---:|---:|
| `source-no-download` | No | Yes | Yes | No |
| `source-path-only` | No | Yes | Yes | No |
| `source-download-default` | Yes | **Yes** | Yes | No |
| `source-download-path` | Yes | **Yes** | Yes | No |
| `source-download-path-deep` | Yes | **Yes** | Yes | No |
| `plan` | Yes | **Yes** | Yes | No |
| `plan-enriched` | Yes | **Yes** | Yes | No |
| `plan-enriched-deep` | Yes | **Yes** | Yes | No |
| `plan-after-unknown` | Yes | **Yes** | Yes | No |
| `plan-enriched-deep-after-unknown` | Yes | **Yes** | Yes | No |
| `plan-download-path-deep` | Yes | **Yes** | Yes | No |

The first two rows are baselines: the diagnostics module is not present for the source scanner.
The three download jobs each fetched 14 Terraform files, and their logs recorded the diagnostic
resource. Every plan job also recorded that resource. Nevertheless, all nine scans with the
diagnostic resource present flagged the monitored cache. All eleven detected the unmonitored
cache and did not flag the direct-reference control; `APPSEC_AZURE_89` reported all three caches.
The lab's result was **4/13 checks passed**, with nine failed relationship checks and two
informational baselines.

**Conclusion:** none of the tested flag combinations fixed this sibling-module connection in
this run. The download flags retrieved the module, but downloading it did not make the connection
rule recognize the relationship. A blocking policy can therefore block a monitored cache.

## Recommendation for the customer's separate-module layout

1. **Keep the modules separate if that is the desired design.** No tested CLI flag is a proven
   fix for this relationship. Validate against the customer's actual module sources, rule and
   CLI version; the lab is a reproducible example, not a guarantee about every configuration.
2. **Scan the inputs needed for the other checks.** For a source scan, enable
   `--download-external-modules` when the required module is remote and provide a custom download
   path only if useful. Local modules do not require this download flag. For a plan scan, run
   `terraform init` and produce the JSON plan first; the download flags are not needed just to
   include resources already expanded into that plan. Neither scan choice fixed this connection
   rule in the lab.
3. **Avoid relying on this connection rule alone as a blocking gate for the affected layout.**
   While investigating, consider report-only handling for this rule or narrowly scoped,
   time-limited exceptions for verified false positives, subject to the customer's risk and
   policy approval. Do not disable unrelated rules or suppress findings without verification.
   As a compensating control, use an approved review of the proposed association and destinations
   before deployment, and verify the actual association after deployment. This lab does not
   implement those controls; post-deployment verification alone does not prevent a bad deployment.
4. **Escalate with evidence.** Share a sanitized plan, module configuration, custom rule definition,
   results and debug logs with support, and rerun after a CLI or scanner update. Review artifacts
   for sensitive data before sharing.

If changing the Terraform structure is acceptable, a direct same-module reference is an
alternative worth testing: the root-module control passed in this lab. That control does **not**
prove every same-module implementation will work; validate any redesign in the customer's own
pipeline before using it as a blocking gate.

### Example scans for their pipeline

These are starting points for scanning, **not fixes for the connection-rule false positive**.
Set `TF_ROOT`, `PLAN_JSON`, `REPO_ID`, `BRANCH` and `MODULE_PATH` for the pipeline and configure
Cortex authentication separately. Ensure the module download location is writable and the
runner has network access to the module source.

```bash
# Source: use download flags when a required module is external.
LOG_LEVEL=DEBUG cortexcli --log --log-level debug code scan \
  --directory "$TF_ROOT" --framework terraform \
  --download-external-modules --external-modules-download-path "$MODULE_PATH" \
  --repo-id "$REPO_ID" --branch "$BRANCH" --source CORTEX_CLI

# Plan: create PLAN_JSON with terraform init/plan/show -json before this scan.
LOG_LEVEL=DEBUG cortexcli --log --log-level debug code scan \
  --file "$PLAN_JSON" --framework terraformplan \
  --repo-root-for-plan-enrichment "$TF_ROOT" \
  --repo-id "$REPO_ID" --branch "$BRANCH" --source CORTEX_CLI
```

Use `--deep-analysis` or `--eval-tf-plan-after-unknown` only when their behavior is needed and
understood for other checks, not as a workaround for this issue. In particular, treating unknown
attributes as set can affect other rule verdicts; assess that trade-off before enabling it.

## Evidence to show

Artifacts are in `labs/t18/.ci/pipeline-<id>/`; the latest report is
[last-run-summary.json](labs/t18/.ci/last-run-summary.json). The directory is ignored by Git.

1. In `terraform-plan/modules.json`, Terraform lists the initialized diagnostics module. In
   `terraform-plan/tfplan.json`, `resource_changes` lists both Redis modules and
   `module.diagnostics.azurerm_monitor_diagnostic_setting.main[0]`.
2. The plan's `configuration.root_module.module_calls.diagnostics.expressions.resource_id.references`
   contains `module.monitored.id`. The monitored module's `id` output references the Redis
   resource. The planned `target_resource_id` is unknown until apply, so this configuration chain
   is important evidence; the lab does not apply it.
3. Each scan's `results.json` contains its findings, and `job.log` contains scanner debug output.
   The job folders preserve the downloaded module files. Search `job.log` for
   `generate_asset_strong_id: module.diagnostics.azurerm_monitor_diagnostic_setting.main` to
   check whether that resource was seen.
4. Compare the three resource addresses in the connection-rule findings. Use the rule ID in
   `last-run-summary.json` to distinguish the temporary rule from other tenant rules.
5. Graph counts and `Building cross variable edges` in logs are observations, not proof of an
   internal root cause. A missing warning is not proof that no unresolved reference exists.

For the run above, inspect the evidence locally:

```bash
python3 -m json.tool labs/t18/.ci/last-run-summary.json
grep 'generate_asset_strong_id: module.diagnostics.azurerm_monitor_diagnostic_setting.main' \
  labs/t18/.ci/pipeline-1796320040/source-download-path/job.log | head -1
```

In the plan, the module input references `module.monitored.id`; the module output references
`azurerm_redis_cache.this.id`. The planned diagnostic setting's `target_resource_id` is unknown
until apply. In the downloaded-source job, the scanner logged the diagnostic asset, while the
custom connection rule still reported the monitored Redis. These observations support a
relationship-detection issue in the tested setup, but do not establish its internal cause.

The job log combines wrapper and scanner output; scanner debug messages may appear inside wrapper
entries marked `ERROR`. Treat the actual message and job result as evidence, not that label alone.
Logs and plans may contain sensitive data in other projects; review before sharing externally.

### Quick presentation sequence

Show the module reference in [main.tf](labs/t18/customer/main.tf), the plan and initialized module
evidence, then the three cache verdicts in the latest summary. Compare a downloaded source scan
with a plan scan and explain whether the correct monitored/unmonitored distinction holds.
