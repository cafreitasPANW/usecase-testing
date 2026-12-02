# Cortex CLI customer use-case labs (T15, T18, T19, T29)

Automated test labs that check whether **cortexcli + Cortex Cloud AppSec** cover four Checkov-era
pipeline use cases. Each lab:

1. **Provisions** its own AppSec custom rules and AppSec policies through the Cortex public API
   (`/public_api/appsec/v1/rules`, `/public_api/appsec/v1/policies`).
2. **Runs a mocked CI/CD pipeline** locally. Jobs are plain bash scripts with CI-style variables
   (`CI_REPO_OWNER`, `CI_COMMIT_BRANCH`, `$ARTIFACTS`, ...) that call `terraform` and `cortexcli`.
   No git server or real CI is needed.
3. **Asserts** exit codes and findings (rule ID, resource, blocked/reported, source mapping) against the
   requirement.
4. **Tears down** everything it created (unless `--keep`).

| Lab | Use case | Status in the customer doc | Lab result (cortexcli v0.111.0) |
|---|---|---|---|
| [T15](#t15--cli-flag-parity-production-gate) | CLI flag parity (production gate) | Supported | ✅ **PASS** 9/9, but uses different flags than the doc |
| [T18](#t18--connected-terraform-resources) | Connected Terraform resources (TAC 04186936) | Partially supported | ⚠️ **8/10**: nested modules are scanned (even external registry modules, in both plan and directory scans), but relationships across module boundaries aren't resolved; `--deep-analysis` doesn't change the findings. Debug logs show why: plan scans skip the graph-edge building that directory scans run |
| [T19](#t19--terraform-plan-deep-scan) | Terraform plan deep scan | Supported | ⚠️ **7/8**: `--deep-analysis` drops `.tf` source mapping; the doc's `--deep-analysis true` syntax can silently disable the gate (exit 0, 0 rules) |
| [T29](#t29--soft-fail-vs-hard-fail-by-label) | Soft-fail vs. hard-fail by label | Supported | ✅ **PASS** 10/10 (`--soft-fail` must be a global flag) |

> **A FAIL in T18 or T19 is a real product gap, not a lab bug.** Those checks will turn green once the
> product behaviour changes, so the labs double as regression tests.

---

## Repository layout

```
.
├── cortex.env.example      # template for cortex.env
├── cortex.env              # tenant URL + API key (chmod 600, git-ignored, never commit)
├── USE_CASES.md            # customer-facing use-case write-ups, rewritten from the lab results
├── cortex_lab.py           # shared harness: API client, mock pipeline, assertions, report
├── t15.py  t18.py  t19.py  t29.py   # one runnable lab per use case
└── labs/
    ├── .terraform-plugin-cache/     # shared provider cache (created on first run)
    ├── t15/tf/main.tf               # AWS: KMS key + S3 buckets
    ├── t18/
    │   ├── mock_azure_msi.py        # fake Azure managed-identity token endpoint
    │   ├── tf/                      # Azure Redis + diagnostic settings in nested modules
    │   │   ├── main.tf
    │   │   └── modules/{platform,redis,diagnostics,redis_with_diag}/main.tf
    │   └── external/                # registry module (claranet/redis/azurerm)
    │       ├── main.tf
    │       └── providers.tf         # provider config so `terraform plan` works here too
    ├── t19/tf/{main.tf,variables.tf,prod.tfvars}   # AWS: for_each, conditionals, default_tags
    └── t29/{src,src-remediated}/main.tf             # AWS: S3/RDS/EBS for label passes
```

Every run writes to `labs/tXX/.ci/` (git-ignored, like all Terraform and scan artifacts):

- `pipeline-<id>/<job>/job.log`: the full output of each pipeline job. T18 scans run with debug
  logging (`LOG_LEVEL=DEBUG` for the embedded scanner plus `cortexcli --log --log-level debug`), so
  this includes the scanner's graph-construction messages
- `pipeline-<id>/<job>/wrapper-debug.log`: the Go wrapper's `--log` file (T18 scans)
- `pipeline-<id>/<job>/results.json`: cortexcli JSON results (`--output json`)
- `pipeline-<id>/terraform-plan/tfplan.json`: the plan that was scanned
- `last-run-summary.json`: every check with PASS/FAIL/INFO, plus the rule and policy IDs used

---

## Installation

### Prerequisites

| Tool | Notes |
|---|---|
| `cortexcli` | Tested with **v0.111.0** (AppSec module 0.873.0) |
| `terraform` | Tested with 1.17. Providers are downloaded from the registry on first run |
| `python3` | 3.10+. Standard library only, no `pip install` needed |
| Network | Cortex tenant API, `registry.terraform.io`, and GitHub (T18 external modules) |

No AWS or Azure account is needed:

- **AWS labs (T15, T19):** the pipeline exports dummy `AWS_*` keys, and the provider skips credential and
  account checks. `plan` on brand-new resources makes no AWS calls.
- **Azure lab (T18):** a **real `terraform plan`** runs against
  [mock_azure_msi.py](labs/t18/mock_azure_msi.py). This local fake of the Azure managed-identity token
  endpoint returns a token the azurerm provider accepts. Provider registration and enhanced validation are
  turned off, so no Azure Resource Manager calls are made.

### Step by step

1. **Clone the repository**

   ```bash
   git clone https://github.com/cafreitasPANW/usecase-testing.git
   cd usecase-testing
   ```

2. **Check Python** (3.10 or newer; nothing to install, the harness uses only the standard library)

   ```bash
   python3 --version
   ```

3. **Install Terraform** (1.x) and make sure it is on your `PATH`

   ```bash
   # macOS (Homebrew)
   brew tap hashicorp/tap && brew install hashicorp/tap/terraform
   # other platforms: https://developer.hashicorp.com/terraform/install

   terraform version
   ```

4. **Install `cortexcli`.** Download the binary for your platform from your Cortex Cloud tenant
   (Application Security → CLI), make it executable and put it on your `PATH`, then check it runs:

   ```bash
   chmod +x cortexcli && sudo mv cortexcli /usr/local/bin/
   cortexcli --version      # -> Cortex CLI version 0.111.0
   ```

   On macOS the scanner needs `SSL_CERT_FILE=/etc/ssl/cert.pem`; the harness sets it for you.

5. **Create a Cortex API key.** In the Cortex console go to *Settings → Configurations → Integrations →
   API Keys* and create a **Standard** key whose role can view and edit **AppSec Rules** and
   **AppSec Policies** and run **CLI code scans**. Note the key, the key ID and the tenant API URL.

6. **Create `cortex.env`** from the template and fill in the three values:

   ```bash
   cp cortex.env.example cortex.env
   chmod 600 cortex.env
   ```

   ```ini
   CORTEX_API_BASE_URL=https://api-<tenant>.xdr.us.paloaltonetworks.com
   CORTEX_API_KEY=<api key>
   CORTEX_API_KEY_ID=<key id>
   ```

   `cortex.env` is git-ignored. To point at another tenant without editing the file, export
   `LAB_CORTEX_API_BASE_URL`, `LAB_CORTEX_API_KEY` and `LAB_CORTEX_API_KEY_ID`; they take precedence.

   The pipeline removes any `CORTEX_*` variables already in your shell, so a different tenant's credentials
   (e.g. from `~/cortex.env` or your profile) can't leak into the scans.

7. **Verify the setup** without running a full lab. This only talks to the API (and deletes any leftover
   `LAB-T29` objects, which is harmless on a fresh tenant):

   ```bash
   python3 t29.py --cleanup-only
   ```

   A `Missing required tools on PATH` or `Missing [...]: create .../cortex.env` message points at the
   step that is still incomplete; an HTTP 401/403 means the key or its role is wrong.

---

## Running the labs

1. **Run one lab at a time** from the repository root. Each lab is self-contained: it creates its rules and
   policies, runs the mock pipeline, prints the report and cleans up.

   ```bash
   python3 t15.py      # CLI flag parity (production gate)
   python3 t18.py      # Connected Terraform resources
   python3 t19.py      # Terraform plan deep scan
   python3 t29.py      # Soft-fail vs. hard-fail by label
   ```

   The first run of T15/T18/T19 is slower: `terraform init` downloads the providers into
   `labs/.terraform-plugin-cache/` (shared by all labs afterwards).

2. **Read the report** printed at the end (see [Report format](#report-format)). The last line is
   `LAB PASSED` or `LAB FAILED` with the assertion count.

3. **Inspect the evidence** in `labs/tXX/.ci/`: `last-run-summary.json` has every check, and each
   `pipeline-<id>/<job>/` folder has the full `job.log`, the cortexcli `results.json` and the scanned
   `tfplan.json`.

4. **Optional flags:**

   | Option | Effect |
   |---|---|
   | `-v`, `--verbose` | Stream the full output of every pipeline job |
   | `--keep` | Leave the lab's rules and policies on the tenant (to inspect them in the console) |
   | `--cleanup-only` | Delete leftover `LAB-Txx` rules and policies and exit |

   ```bash
   python3 t18.py -v --keep   # full logs, keep the objects on the tenant
   python3 t18.py --cleanup-only
   ```

- **Exit code:** `0` when every hard assertion passes, `1` otherwise.
- **Runtime:** each lab takes about 4-7 minutes, because every scan uploads to the tenant (roughly 30 s each).
- **Sequential runs:** run the labs one after another. Parallel runs share `~/.cortexcli/APPSEC` and have
  crashed the embedded scanner (exit code 2). The harness retries such crashes up to twice.
- **Interrupted run?** Leftover `LAB-Txx` objects are removed automatically at the start of the next run,
  or right away with `--cleanup-only`.

### Report format

The report at the end of each run uses three tags:

- **PASS / FAIL:** a hard assertion about the requirement.
- **INFO:** evidence that doesn't affect the verdict, typically the commands exactly as written in the
  customer doc and what cortexcli does with them.

```
 [PASS] Pass 2 (hard-fail, --blocked-only): exits 1
 [INFO] Doc syntax `code scan ... --soft-fail` (flag after the sub-command)
        exit=2; rejected by cortexcli v0.111 -> --soft-fail is a GLOBAL flag: `cortexcli --soft-fail code scan ...`
LAB PASSED  10/10 assertions passed, 1 informational
```

---

## How the labs work

### Code tour (start here)

Two files matter for reading any lab:

- **[cortex_lab.py](cortex_lab.py)** — the shared harness, four building blocks:
  - `CortexAPI` — a ~60-line client for the Cortex public API (create/list/delete rules and policies).
  - `MockPipeline` / `JobResult` — runs each CI "job" as a bash script with CI-style env variables,
    captures `job.log` plus artifacts, and parses `results.json` into `Finding` objects
    (`job.findings()`).
  - `Lab` — the lifecycle object: `with lab:` provisions rules/policies, `lab.check(name, passed,
    detail)` records assertions, and `lab.report()` prints PASS/FAIL/INFO and writes
    `last-run-summary.json`. Teardown is automatic unless `--keep`.
  - helpers — `load_findings` (JSON → `Finding`), `fmt_findings`, `explain_cli_error`.
- **`tXX.py`** — one runnable lab per use case, each laid out the same way, top to bottom:
  1. *scenario definitions* (what gets scanned, in which modes),
  2. *pipeline job scripts* (the bash each job runs),
  3. *AppSec rule + policy provisioning* (`setup()`),
  4. *result interpretation helpers*,
  5. *`main()`*: run the jobs, then a flat list of `lab.check(...)` assertions.

A lab never asserts inside job scripts; every claim is a named `lab.check` so the final report reads
like the use-case write-up. To understand a lab, read its module docstring, then jump straight to the
`lab.check` calls in `main()`.

### Isolation on a shared tenant

- **Names:** all objects are named `LAB-T15 …`, `LAB-T29 …` and so on. Leftovers from a crashed run are
  removed at the start of the next run.
- **Scope:** every policy has only the **CI Code** trigger enabled and is scoped with
  `repository_name CONTAINS <lab repo id>`. The repo IDs are:
  - T15: `cortex-lab/t15-flag-parity`
  - T18: `cortex-lab/t18-connected-resources`
  - T19: `cortex-lab/t19-plan-deep-scan`
  - T29: `cortex-lab/t29-sf-hf-labels`
- **Scans:** run in the default upload mode, so blocking decisions come from the platform's AppSec policies.
  A scan shows up under *Application Security → CI Scans*; the URL is in each `job.log`.

> ⚠️ **Tenant behaviour discovered by the labs:** when the tenant has **no** CI-trigger policies at all,
> cortexcli evaluates every rule and never blocks. As soon as **any** enabled CI-trigger policy exists,
> cortexcli evaluates **only the rules selected by policies whose scope covers the repo**. Repos outside
> every policy scope run **0 rules**.
>
> So while a lab is running, CLI scans of *other* repositories on the same tenant can come back empty.
> This is also why each lab creates a **"built-in advisory"** policy, so built-in rules are still evaluated
> and reported for the lab repo.

### Policy model (all labs)

| Policy | Condition | CI action | Effect in the CLI |
|---|---|---|---|
| built-in advisory | `Finding Type = IAC_MISCONFIGURATION` | `reportCicd` only | Listed in the output, `policy_matches[].is_blocked=false`, exit code unaffected |
| custom gate | `Finding Type = IAC_MISCONFIGURATION AND AppSec Rule Label = <label>` | `blockCicd` + `reportCicd` | "✗ Block due to AppSec Policies", `is_blocked=true`, **exit 1** |

### cortexcli quirks the harness handles

| Quirk | Handling |
|---|---|
| On macOS the bundled scanner crashes with `pygit2 … OpenSSL error: failed to load certificates` | The pipeline sets `SSL_CERT_FILE=/etc/ssl/cert.pem`. Real macOS runners need the same. |
| `--output cli,json` writes only the CLI text to `--output-file-path` | Asserted jobs use `--output json` |
| `--upload-mode no-upload` ignores policies and exits 1 on any finding | Labs use upload mode |
| The policy create API returns `204` with no body | The harness looks the new policy up by name |
| The policy/rule delete API reports an already-deleted object as `422 BadParamsError … not found` (not `404`) | The harness treats that response as success during teardown |
| Plan findings keep `file_path=/tfplan.json` even with enrichment | Enrichment is checked through `code_block` and `file_line_range`, which point into the `.tf` file |

---

## T15 – CLI flag parity (production gate)

**Requirement:** verify the Checkov production-gate flags `--policy-metadata-filter policy.label`,
`--skip-check CKV*` (as `--skip-rule APPSEC*`) and `EVAL_TF_PLAN_AFTER_UNKNOWN=true`, so that only custom
rules run (and block) when built-in rules are skipped.

### What it sets up

| Object | Definition |
|---|---|
| Rule R1 (`t15_prod_gate`) | `aws_s3_bucket` → `tags.DataClassification` exists |
| Rule R2 (`t15_prod_gate`) | `aws_kms_key` → `rotation_period_in_days` exists. AWS computes this value at apply time, so the plan shows "known after apply" |
| Policy | built-in advisory (report only) |
| Policy | custom gate, label `t15_prod_gate` (block CI) |

Terraform in [labs/t15/tf/main.tf](labs/t15/tf/main.tf):

- `aws_s3_bucket.payments`: compliant
- `aws_s3_bucket.scratch`: missing the tag, a **real** R1 violation
- `aws_kms_key.s3`: rotation enabled, so R2 is a **false positive** unless unknown values are evaluated

### Pipeline jobs

Workspace: `labs/t15/tf`.

| Job | Command (summary) | Expected |
|---|---|---|
| terraform-plan | `terraform init/plan -out=tfplan.binary` + `show -json > tfplan.json` | Plan with 4 resources |
| doc-framework-value | `--framework terraform_plan` (as in the doc) | INFO: rejected |
| baseline-all-rules | `--file tfplan.json --framework terraformplan --repo-root-for-plan-enrichment $(pwd)` | Exit 1. Built-ins reported, custom rules blocked |
| checkov-style-policy-metadata-filter | `--policy-metadata-filter policy.label=…` | INFO: the flag doesn't exist |
| rule-metadata-filter-label | `--rule-metadata-filter rule.label=t15_prod_gate` | Only labelled custom rules among the custom rules, exit 1 |
| skip-rule-APPSEC-wildcard | `--skip-rule 'APPSEC*'` | INFO: also skips custom rules (0 findings) |
| skip-rule-builtin-families | `--skip-rule "APPSEC2_AWS_*,APPSEC_AWS_*"` | Only custom rules, exit 1 |
| after-unknown-off / -flag / -cortex-env / -checkov-env | without the flag / `--eval-tf-plan-after-unknown` / `CORTEX_CODE_EVAL_TF_PLAN_AFTER_UNKNOWN=true` / `EVAL_TF_PLAN_AFTER_UNKNOWN=true` | R2 fails without the flag and passes with each of the three options |
| production-gate | skip built-ins + label filter + after-unknown | Only R1 on `aws_s3_bucket.scratch`, blocked, exit 1 |

The `--skip-rule` pattern is derived from the built-in rule families seen in the baseline job.

### Result: ✅ 9/9 PASS

**Checkov → cortexcli mapping proven by the lab:**

| Checkov | cortexcli v0.111 equivalent | Verified behaviour |
|---|---|---|
| `--policy-metadata-filter policy.label=X` | `--rule-metadata-filter rule.label=X` | Keeps only custom rules with label X and drops other custom rules. **Built-in rules are not filtered** by this flag |
| `--skip-check CKV*` | `--skip-rule "APPSEC_AWS_*,APPSEC2_AWS_*"` (one wildcard per built-in family) | Leaves only `APPSEC_CUSTOM_*` rules, which still block |
| `--skip-check CKV*` translated literally as `--skip-rule 'APPSEC*'` | ❌ don't use | Also matches `APPSEC_CUSTOM_*`, so nothing runs and the gate never blocks |
| `EVAL_TF_PLAN_AFTER_UNKNOWN=true` | `--eval-tf-plan-after-unknown` or `CORTEX_CODE_EVAL_TF_PLAN_AFTER_UNKNOWN=true` | Removes the R2 false positive. The Checkov env var is also honoured |
| Custom-only production gate | `--skip-rule <built-in families> --rule-metadata-filter rule.label=X --eval-tf-plan-after-unknown` | Only the true custom violation blocks (exit 1) |

**Other observations:**

- **`--framework terraform_plan`** (as written in the doc) fails with exit 2:
  `Invalid configuration — framework.0: Input should be 'TERRAFORM', 'TERRAFORMPLAN', …`.
  Use `--framework terraformplan` (case-insensitive).
- **Unknown values that reference other resources** (e.g. `kms_master_key_id = aws_kms_key.s3.arn`) are
  already resolved from the plan's `configuration` section. The after-unknown flag only matters for values
  the provider computes itself.
- **`--repo-root-for-plan-enrichment`** maps findings back to `main.tf` line ranges and code blocks
  (e.g. `aws_s3_bucket.scratch → main.tf:47-52`).

**What the debug logs show** (every scan runs with `LOG_LEVEL=DEBUG` + `cortexcli --log --log-level debug`):

- `--rule-metadata-filter rule.label=t15_prod_gate` is passed into the scan start as
  `'rule_labels': ['t15_prod_gate']` — the filter is applied when the rule set is assembled, not by
  post-filtering findings.
- `--skip-rule "APPSEC2_AWS_*,APPSEC_AWS_*"` translates to the embedded scanner's internal checkov IDs:
  the debug log shows `should_skip_check CKV_AWS_103: True` and 71 more — proof that each `APPSEC_*`
  family maps to `CKV_*` checks under the hood.
- `--framework terraformplan` also **restricts the scanners**: the log records `skipping scanner SECRETS
  due to --framework/--skip-framework filters (allow=['TERRAFORMPLAN'])`. A plan-only pipeline needs a
  separate pass (without `--framework`) if secrets scanning is wanted.
- The plan scan's resource graph is `5 vertices, 6 edges` — plan graphs contain only resources/providers
  (see T18 for why that matters for connection rules).

---

## T18 – Connected Terraform resources

**Requirement:** resolve relationships across resources in Terraform plans (Azure Redis Cache ↔ diagnostic
settings across nested modules) so findings aren't missed (TAC 04186936).

**TAC 04186936** (RFE, previously Prisma Cloud PANWRFE-I-1429) reports two symptoms:

1. *"Checkov/Cortex CLI is unable to scan nested modules, leading to false negatives on redis cache"*
2. *"an inability to discover relationships between redis cache and diagnostics settings"*

The lab tests each symptom separately, across five module layouts ("topologies") and every scan mode, with
and without `--deep-analysis` used correctly (no value).

### What it sets up

**Connection rule** (label `t18_redis`):

```yaml
definition:
  and:
    - cond_type: filter
      attribute: resource_type
      value: [azurerm_redis_cache]
      operator: within
    - cond_type: connection
      resource_types: [azurerm_redis_cache]
      connected_resource_types: [azurerm_monitor_diagnostic_setting]
      operator: exists
```

**Policies:** the built-in advisory policy plus a custom gate for label `t18_redis` (block CI).

**Terraform** in [labs/t18/tf](labs/t18/tf): five Redis topologies.

| Topology | Layout | Expected verdict |
|---|---|---|
| `control` | `azurerm_redis_cache.control` + diagnostic setting in the **root** module | connected |
| `bundle` | `module.redis_bundle`: cache + diagnostic setting inside **one child module** | connected |
| `parent` | `module.redis_parent_diag` (cache) + **root** diagnostic setting with `target_resource_id = module.redis_parent_diag.id` | connected |
| `sibling` | `module.platform.module.redis_monitored` (cache) + `module.platform.module.redis_diagnostics` (diagnostic setting, `target_resource_id = module.redis_monitored.id`), i.e. **sibling modules** (the TAC pattern) | connected |
| `unmonitored` | `module.platform.module.redis_unmonitored`: no diagnostic setting, `public_network_access_enabled = true` passed in through a module variable | **flagged** |

[labs/t18/external/main.tf](labs/t18/external/main.tf) uses the registry module `claranet/redis/azurerm`.
That module wires diagnostics through a second external module, `claranet/diagnostic-settings/azurerm`.
The external scenario is exercised **both ways**: as a directory scan (which must download the modules)
and as a real `terraform plan` + plan scan (which must not).

### Pipeline jobs

Workspace: `labs/t18/tf`. Every scan job runs with full debug logging — `LOG_LEVEL=DEBUG` for the
embedded (checkov-based) scanner and `cortexcli --log --log-level debug` for the Go wrapper — and
saves `job.log` + `wrapper-debug.log` to its artifacts directory.

| Job | Command (summary) |
|---|---|
| terraform-plan | Starts `mock_azure_msi.py`, then `terraform init/plan/show` with `ARM_USE_MSI=true` (11 resources) |
| doc-command | The doc's recommended command verbatim (`--framework terraform_plan --deep-analysis true`), INFO |
| scan-plan | `--file tfplan.json --framework terraformplan` |
| scan-plan-enriched | … + `--repo-root-for-plan-enrichment "$(pwd)"` |
| scan-plan-enriched-deep | … + `--deep-analysis`. **The use case's recommendation, with correct syntax** |
| scan-directory | `--directory . --framework terraform` |
| scan-directory-deep | … + `--deep-analysis` |
| external-dir-scan-deep | `--directory ../external --download-external-modules --deep-analysis` |
| external-terraform-plan | `terraform init/plan/show` in `../external` (azurerm v5, same mock MSI) |
| external-scan-plan-enriched-deep | plan scan of the external scenario's `tfplan.json` — **no** `--download-external-modules` |

### Result: ⚠️ 8/10 (two real gaps, same root cause)

| Check | Result |
|---|---|
| Plan contains all five topologies | ✅ |
| **TAC symptom 1:** nested modules are scanned. `APPSEC_AZURE_89` (public network access), whose value comes in through a nested-module variable, fires on `unmonitored` only, in **every** mode | ✅ **not reproduced** |
| Control: same-module cache + diagnostic setting (root and child module) counts as connected | ✅ (the rule is correct) |
| Redis without a diagnostic setting is flagged and blocks (exit 1) | ✅ |
| **TAC symptom 2a:** parent → child relationship (via module output) resolved in the recommended plan scan | ❌ **GAP** |
| **TAC symptom 2b:** sibling-module relationship resolved in the recommended plan scan | ❌ **GAP** |
| `--download-external-modules` fetches the registry module and its nested external module | ✅ |
| Resources inside the downloaded modules are scanned (findings under `.external_modules/…`) | ✅ |
| `terraform plan` of the external scenario contains the registry module's resources (incl. the nested module) | ✅ |
| Plan scan sees the external modules' resources **without** `--download-external-modules` | ✅ |

**Connection-rule matrix** (printed by the lab on every run; `OK` = correct verdict, `XX` = wrong):

| Mode | control | bundle | parent | sibling | unmonitored | external |
|---|---|---|---|---|---|---|
| plan | ✅ connected | ✅ connected | ❌ flagged | ❌ flagged | ✅ flagged | — |
| plan + enrichment | ✅ connected | ✅ connected | ❌ flagged | ❌ flagged | ✅ flagged | — |
| plan + enrichment + `--deep-analysis` | ✅ connected | ✅ connected | ❌ flagged | ❌ flagged | ✅ flagged | ❌ flagged |
| directory | ✅ connected | ✅ connected | ✅ connected | ❌ flagged | ✅ flagged | — |
| directory + `--deep-analysis` | ✅ connected | ✅ connected | ✅ connected | ❌ flagged | ✅ flagged | ✅ connected |

(The external column is the claranet registry module, whose diagnostic setting lives in a nested child
module — so in plan scans it hits the same cross-module limitation as `parent`.)

### Why: what the debug logs show

Running every scan with scanner debug logging (`LOG_LEVEL=DEBUG`) exposes the root cause. The scanner
logs its resource-graph construction, and the two scan families build **different graphs** from the
same infrastructure:

| Scan | Graph log evidence (from `job.log`) |
|---|---|
| plan (any variant) | `[TerraformLocalGraph] created 12 vertices` / `created 20 edges` — and **nothing else**: no edge-enrichment steps run |
| directory (any variant) | `Building graph from parsed module` → `created 44 vertices` / `created 68 edges` → **`Building cross variable edges`** → `Rendering variables, graph has 44 vertices and 68 edges` |
| external plan | `created 4 vertices` / **`created 0 edges`** — every reference crosses a module boundary, so the plan graph has no edges at all |
| external directory | `created 103 vertices` / `created 147 edges` |

- The **directory graph** contains vertices for variables, outputs and module calls (44 vertices for 11
  resources), and runs a *"Building cross variable edges"* pass that stitches references across module
  boundaries. That's why `parent` resolves there.
- The **plan graph** only contains resource/provider vertices (12 for the same code) and never runs that
  pass, so any `target_resource_id` that travels through a module output or variable produces no edge —
  hence the `parent`, `sibling` and `external` false positives.
- Neither graph resolves the **two-hop sibling chain** (output → parent input → variable), so `sibling`
  fails even in directory scans.
- The gap is **silent**: `results.json` has `parsing_errors: null` in every mode, and the debug logs
  contain no "unresolved reference" warning. The lab's INFO check "Sibling false positive is a
  RELATIONSHIP gap, not a scanning gap" prints the proof: both sibling resources appear in the scanned
  plan and in the scanner's asset log, yet the connection rule still fires.

### Does `--deep-analysis` work when used correctly?

**It runs, but it changes nothing for this use case.** With the correct syntax (`--deep-analysis`, no value):

- **Findings:** the plan scan's set of (rule, resource) findings is **identical** with and without
  `--deep-analysis`, and so is the directory scan's. It resolves no additional relationships, and the
  debug logs show the same graph (12 vertices / 20 edges) with and without it.
- **Source mapping:** its only measurable effect is negative. `.tf` mapping drops from **28/28** findings
  (enrichment only) to **2/28** (enrichment + deep analysis), the same gap seen in T19.

### Conclusion for TAC 04186936

- **Symptom 1 (nested modules not scanned → false negatives on Redis) is fixed** in cortexcli v0.111.
  Resources in nested local modules, and in external registry modules, are scanned. Values passed through
  module variables are resolved in both plan and directory scans. For **plan scans external modules don't
  even need `--download-external-modules`**: `terraform init` already resolved them, so their resources are
  in `tfplan.json` and get scanned like any other.
- **Symptom 2 (relationship discovery) is only partially fixed.** Connections resolve when the cache and the
  diagnostic setting are in the same module.
  - **Plan scans:** any module boundary breaks the connection — parent ↔ child via a module output,
    sibling modules, and external registry modules alike. Root cause (from the debug logs): the plan-scan
    graph has no variable/output vertices and skips the cross-variable edge-building pass.
  - **Directory scans:** parent ↔ child resolves, but **sibling modules (the customer's pattern) still fail
    in every mode**.
  - **`--deep-analysis` doesn't help either way.** A connection rule therefore produces **false positives**:
    a monitored cache is reported, and blocks, as having no diagnostic setting.
  - **The failure is silent:** no parsing error, no warning, no finding marks the unresolved reference.
- **Customer workaround until fixed:** put the diagnostic setting in the same module as the Redis cache
  (as `bundle` does), and/or use a directory scan if the diagnostic setting sits in a parent module.
  Escalate the RFE with `python3 t18.py` as the reproducer.

The doc's recommended command also fails as written: `--framework terraform_plan` and `--deep-analysis true`
(see T19).

---

## T19 – Terraform plan deep scan

**Requirement:** scan `tfplan.json` together with the Terraform source so findings reflect resolved plan
values and map back to `.tf` files and line numbers.

### What it sets up

| Object | Definition | Depends on |
|---|---|---|
| C1 (`t19_plan`) | `aws_s3_bucket` → `tags_all.Owner` exists | provider `default_tags` |
| C2 (`t19_plan`) | `aws_s3_bucket_versioning` → `versioning_configuration.status == Enabled` | `environment == "prod" ? "Enabled" : "Suspended"` |
| C3 (`t19_plan`) | `aws_s3_bucket_public_access_block` → `block_public_acls == true` | `for_each` over `var.buckets` (`assets` is public) |
| Policies | built-in advisory + custom gate, label `t19_plan` (block) | |

[prod.tfvars](labs/t19/tf/prod.tfvars) is **not** auto-loaded, so a static scan only sees the defaults
(`environment = "dev"` and one `logs` bucket). The plan uses `-var-file=prod.tfvars`.

### Pipeline jobs

Workspace: `labs/t19/tf`. CI variables: `CI_REPO_OWNER=cortex-lab`, `CI_REPO_NAME=t19-plan-deep-scan`,
`CI_COMMIT_BRANCH=main`.

| Job | Command | Expected |
|---|---|---|
| terraform-plan | `terraform init`, `plan -var-file=prod.tfvars -out=tfplan.binary`, `show -json` | 9 resources (3 × `for_each`) |
| doc-command | The doc's step 3 verbatim (global `--api-*` flags, `--framework terraform_plan`, `--deep-analysis true`) | INFO |
| plan-deep-scan | Same, corrected: `--framework terraformplan`, `--deep-analysis` | Resolved values and source mapping |
| plan-enriched-scan | Same without `--deep-analysis` | Source mapping |
| plan-deep-scan-space-true | Corrected framework but `--deep-analysis true` | INFO |
| plan-scan-no-enrichment | `--file tfplan.json` only | INFO |
| static-source-scan | `--directory . --framework terraform` | Shows what a static scan gets wrong |

Corrected CI command (step 3 of the use case):

```bash
cortexcli \
  --api-base-url "${CORTEX_API_URL}" \
  --api-key "${CORTEX_API_KEY}" \
  --api-key-id "${CORTEX_API_KEY_ID}" \
  code scan \
  --file tfplan.json \
  --framework terraformplan \
  --repo-root-for-plan-enrichment "$(pwd)" \
  --repo-id "${CI_REPO_OWNER}/${CI_REPO_NAME}" \
  --branch "${CI_COMMIT_BRANCH}" \
  --source "CORTEX_CLI"
# add --deep-analysis (no "true") only if you can live without .tf line mapping, see the gap below
```

### Result: ⚠️ 7/8 (one real gap)

| Check | Result |
|---|---|
| Plan resolved `prod.tfvars`: 3 `for_each` instances per resource type | ✅ |
| Deep scan completes and the custom gate blocks (exit 1) | ✅ |
| `for_each`: C3 fails **only** for `aws_s3_bucket_public_access_block.this["assets"]` | ✅ |
| Conditional: C2 passes for every bucket (prod → `Enabled`) | ✅ |
| Provider defaults: C1 passes for every bucket (`default_tags` → `tags_all`) | ✅ |
| `--repo-root-for-plan-enrichment` maps every finding (`for_each` included) to `main.tf` blocks and lines | ✅ |
| **Enrichment + `--deep-analysis` keeps the `.tf` mapping** | ❌ **GAP** |
| A static `.tf` scan gives the wrong answer | ✅ (see below) |

**What the static scan gets wrong:**

- **Misses** the public `assets` bucket (false negative).
- **Falsely flags** C1 and C2 on `logs`, because it can't see `default_tags` or the prod conditional.

**The gap:** with `--deep-analysis` (or `--deep-analysis=true`), only **2 of 72** findings keep their
`.tf` line range and code block. Without it, or with `--deep-analysis=false`, **72 of 72** are mapped.
The resolved values are correct in both cases; only the source mapping is lost.

**Doc issues (INFO):**

- **`--framework terraform_plan`** is rejected (exit 2). Use `terraformplan`.
- **`--deep-analysis true`: boolean flags don't take a separate value, and this one can silently disable
  the gate.** The word `true` ends flag parsing, so every later flag (`--repo-id`, `--branch`,
  `--output-file-path`, …) is ignored. Two failure modes were observed on the same CLI version:
  - a loud one — the platform rejects the scan with `ERROR: Input `repo-id` is missing` (exit 2);
  - a **silent** one (later runs, same command) — the scan proceeds without the ignored flags, reports
    `AppSec rules → 0`, writes no results file and **exits 0**: the pipeline goes green with zero rules
    evaluated. The lab records this as `SILENT GATE BYPASS` in its INFO check.
  Use `--deep-analysis` or `--deep-analysis=true` — and treat any scan log showing `AppSec rules → 0` as
  a broken gate, not a clean result.

---

## T29 – Soft-fail vs. hard-fail by label

**Requirement:** run separate pipeline passes using label sets (`canada_sf` vs `canada_hf`): soft-fail
findings are reported, hard-fail findings block.

### What it sets up

| Object | Definition |
|---|---|
| SF1 (`canada_sf`) | `aws_s3_bucket` → `tags.CostCenter` exists |
| SF2 (`canada_sf`) | `aws_s3_bucket` → `tags.DataResidency == canada` |
| HF1 (`canada_hf`) | `aws_db_instance` → `storage_encrypted == true` |
| HF2 (`canada_hf`) | `aws_ebs_volume` → `encrypted == true` |
| Policy `canada_sf` | label `canada_sf` → CI `reportCicd` only (soft-fail) |
| Policy `canada_hf` | label `canada_hf` → CI `blockCicd` + `reportCicd` (hard-fail) |

Source trees:

- [src/main.tf](labs/t29/src/main.tf): violates both label sets.
- [src-remediated/main.tf](labs/t29/src-remediated/main.tf): `canada_hf` violations fixed; `canada_sf`
  violations kept on purpose.

### Pipeline jobs

Workspace: `labs/t29/src`. No Terraform is needed; these are directory scans.

| Stage / job | Command | Expected |
|---|---|---|
| option-a / single pass | `cortexcli code scan --directory . --repo-id … --branch …` | Exit 1. HF findings BLOCK, SF findings report |
| option-b / pass1-soft-fail-doc | `code scan … --soft-fail --output cli` (as in the doc) | INFO: rejected |
| option-b / pass1-soft-fail | `cortexcli --soft-fail code scan …` | Exit 0, SF and HF both reported |
| option-b / pass2-hard-fail | `cortexcli code scan … --blocked-only` | Exit 1, only HF findings |
| label-passes / sf | `--rule-metadata-filter rule.label=canada_sf` | Exit 0, only SF rules |
| label-passes / hf | `--rule-metadata-filter rule.label=canada_hf` | Exit 1, only HF rules |
| remediated / pass1 | `cortexcli --soft-fail code scan …` on `src-remediated` | Exit 0, SF still reported |
| remediated / pass2 | `… --blocked-only` on `src-remediated` | Exit 0 (nothing blocking) |

Corrected two-pass pipeline (Option B):

```bash
# PASS 1: advisory soft-fail pass (always exits 0). --soft-fail is a GLOBAL flag.
cortexcli --soft-fail code scan --directory . --repo-id "${REPO_ID}" --branch "${BRANCH}" --output cli

# PASS 2: hard-fail blocking pass (exits 1 only on Block-CI policy matches)
cortexcli code scan --directory . --repo-id "${REPO_ID}" --branch "${BRANCH}" --blocked-only
```

### Result: ✅ 10/10 PASS

- **Option A:** one scan blocks (exit 1). `canada_hf` findings carry `is_blocked=true`; `canada_sf` findings
  are reported only.
- **Option B:** Pass 1 exits 0 and reports everything. Pass 2 exits 1 and lists only the `canada_hf`
  findings.
- **Label-isolated passes:** `--rule-metadata-filter rule.label=…` runs exactly one label set. The
  `canada_sf` pass exits 0 and the `canada_hf` pass exits 1.
- **After remediation:** the hard-fail pass exits 0 while `canada_sf` findings are still reported.
- **Doc issue (INFO):** `cortexcli code scan … --soft-fail` fails with
  `flag provided but not defined: -soft-fail` (exit 2). Put the flag before the subcommand:
  `cortexcli --soft-fail code scan …`.

**What the debug logs show:**

- `--soft-fail` is implemented in the **Go wrapper as exit-code suppression**, after the scan and policy
  evaluation finished. The wrapper log shows
  `applyExitCodeSuppression: shouldSoftFail=true … exitCode=1` followed by
  `suppressing error due to soft-fail`. Findings, `is_blocked` flags and platform uploads are identical
  to a normal run — only the process exit code changes, which is exactly what an advisory pass needs.
- `--rule-metadata-filter rule.label=canada_sf` enters the scan start as `'rule_labels': ['canada_sf']`,
  the same mechanism proven in T15.
- Directory scans without `--framework` run **two scanners**: `scanner_names: ['SECRETS', 'IAC']` — so the
  two-pass pipeline also covers secrets by default.

---

## Corrections to the customer use-case doc

| Doc says | Use instead (cortexcli v0.111.0) | Affects |
|---|---|---|
| `--framework terraform_plan` | `--framework terraformplan` | T15, T18, T19 |
| `--deep-analysis true` | `--deep-analysis` or `--deep-analysis=true` | T18, T19 |
| `cortexcli code scan … --soft-fail` | `cortexcli --soft-fail code scan …` | T29 |
| `--policy-metadata-filter policy.label` | `--rule-metadata-filter rule.label=<label>` (custom rules only) | T15 |
| `--skip-rule APPSEC*` replaces `--skip-check CKV*` | `--skip-rule "APPSEC_AWS_*,APPSEC2_AWS_*,…"` (built-in families only) | T15 |
| `EVAL_TF_PLAN_AFTER_UNKNOWN=true` | `--eval-tf-plan-after-unknown` / `CORTEX_CODE_EVAL_TF_PLAN_AFTER_UNKNOWN=true` (the legacy var also works) | T15 |

## Open product gaps (to raise with Palo Alto Networks)

1. **T18 – connection resolution across module boundaries (TAC 04186936 / PANWRFE-I-1429):** a connection rule
   (`azurerm_redis_cache` → `azurerm_monitor_diagnostic_setting`) only resolves when both resources are in
   the same module.
   - **Plan scans:** parent ↔ child (via a module output), sibling-module and external-registry-module
     relationships are missed. Debug logs show the plan graph has no variable/output vertices and skips
     the `Building cross variable edges` pass that directory scans run (12 vertices/20 edges vs 44/68 for
     the same code; the external scenario's plan graph has **0 edges**).
   - **Directory scans:** sibling-module relationships are missed.
   - `--deep-analysis` produces identical findings, so it doesn't help. The result is false positives that
     block CI, and the miss is **silent**: no parsing error, warning or finding marks the unresolved
     reference.
   - Reproducer: `python3 t18.py`.
2. **T19 – `--deep-analysis` drops plan → source enrichment:** with `--repo-root-for-plan-enrichment`
   **and** `--deep-analysis`, findings lose their `.tf` line ranges and code blocks (2/72 mapped, versus
   72/72 without deep analysis). Reproducer: `python3 t19.py`.
3. **T19 – `--deep-analysis true` can silently disable the gate:** the stray `true` ends flag parsing and
   every later flag (`--repo-id`, `--output-file-path`, …) is dropped **without any warning**. Depending on
   backend validation the scan either fails loudly (exit 2, `Input repo-id is missing`) or proceeds with
   `AppSec rules → 0` and **exits 0** — a green pipeline with no rules evaluated. The CLI should reject
   unexpected positional arguments. Reproducer: `python3 t19.py` (job `plan-deep-scan-space-true`).

---

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `401 Public API request unauthorized` | Wrong tenant URL for the key: use the URL from *Settings → API Keys → Copy API URL* |
| `403 Insufficient permissions for api key` | The key's role lacks AppSec Rules/Policies edit or CLI scan permissions |
| Scan exits 1 immediately with `pygit2 … failed to load certificates` in `~/.cortexcli/cortexcli-log` | Set `SSL_CERT_FILE=/etc/ssl/cert.pem` (the harness does this automatically) |
| Job exits 2 with only `process exited with error` | Embedded scanner crash, usually from parallel runs. Run the labs sequentially |
| `AppSec rules → 0` in a scan | No enabled CI policy covers that repo ID while other CI policies exist (see [Isolation](#isolation-on-a-shared-tenant)) |
| Leftover `LAB-…` rules or policies after an interrupted run | `python3 tXX.py --cleanup-only` |
| T18 plan fails with `building account` / `Resource Provider` errors | The mock MSI server didn't start (is port 18999 or 18998 in use?), or the `ARM_*` variables were overridden |
| T18 external plan fails with `ARM_PROVIDER_ENHANCED_VALIDATION has been removed in v5.0` | The external scenario uses azurerm v5 (required by claranet/redis); the job unsets that variable — don't re-export it globally |
