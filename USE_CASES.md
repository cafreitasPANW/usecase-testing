# Cortex CLI – Customer Use Cases (validated)

> **Validation basis:** every statement below was verified with the automated labs in this repository
> (`t15.py`, `t18.py`, `t19.py`, `t29.py`). The labs ran against a Cortex Cloud tenant with
> **cortexcli v0.111.0** (AppSec module 0.873.0) and Terraform 1.17, with full debug logging
> (`LOG_LEVEL=DEBUG` + `cortexcli --log --log-level debug`) captured for every scan. Lab results and debug
> evidence are quoted per use case. See [README.md](README.md) for how to re-run them.

## Common prerequisites and behaviour (applies to all use cases)

- **Policy-driven evaluation.** cortexcli doesn't decide locally what blocks. It evaluates the rules selected
  by the **AppSec Policies whose CI Code trigger is enabled and whose scope covers the repository** (`--repo-id`):
  - If the tenant has **no** CI-trigger policies at all, every rule is evaluated and nothing blocks.
  - As soon as **any** CI-trigger policy exists, a repository outside every policy scope evaluates
    **0 rules**. To keep built-in rules visible, create an advisory (report-only) policy for them.
- **Results are uploaded by default.** Policy actions (Block CI / CLI report) are applied in the default
  upload mode, and the scan shows up under *Application Security → CI Scans*.
  - **Caveat:** in our tests, `--upload-mode no-upload` didn't apply policies and exited 1 on any finding.
- **Exit codes:**
  - `0`: no blocking finding
  - `1`: at least one finding matched a policy with **Block CI**
  - `2`: usage/configuration error or scanner crash. `--no-fail-on-crash` turns crashes into 0; it doesn't
    suppress usage errors.
- **Boolean flags take no separate value.**
  - Write `--deep-analysis`, `--download-external-modules`, `--eval-tf-plan-after-unknown`, or the `=true`
    form, e.g. `--deep-analysis=true`.
  - `--deep-analysis true` breaks the command **silently or loudly**: `true` ends flag parsing and every
    later flag (`--repo-id`, `--branch`, `--output-file-path`, …) is ignored without warning. Observed
    outcomes on v0.111 (both in the T19 lab):
    - the platform rejects the scan: ``ERROR: Input `repo-id` is missing`` (exit 2), or
    - the scan proceeds **without** the ignored flags, reports `AppSec rules → 0`, writes no results file
      and **exits 0** — a green pipeline with zero rules evaluated (silent gate bypass).
    Treat `AppSec rules → 0` in any CI log as a broken gate, not a clean result.
- **The Terraform plan framework is `terraformplan`** (case-insensitive). `terraform_plan` is rejected with
  `Invalid configuration — framework.0: Input should be 'TERRAFORM', 'TERRAFORMPLAN', …` (exit 2).
- **`--soft-fail` is a global flag:** `cortexcli --soft-fail code scan …`. Placed after `code scan`, it fails
  with `flag provided but not defined: -soft-fail`.
- **macOS runners:** the bundled scanner may fail to load CA certificates (`pygit2 … OpenSSL error`). Export
  `SSL_CERT_FILE=/etc/ssl/cert.pem`.
- **Debug logs for support cases:** `cortexcli --log --log-level debug` (global flags, before `code scan`)
  writes the Go wrapper's log to `~/.cortexcli/cortexcli-log/cortexcli-<id>.log`. Setting the environment
  variable `LOG_LEVEL=DEBUG` additionally makes the embedded scanner print its checkov-style debug log
  (graph construction, assets, rule evaluation) to stderr. The labs archive both per scan under
  `labs/tXX/.ci/pipeline-<id>/<job>/` (`job.log`, `wrapper-debug.log`), which is where the proof quoted in
  this document comes from.
- **Output:**
  - Blocking policies are printed as `✗ Block due to AppSec Policies: Policy: <name> | Condition: … | Findings: N`.
  - In `--output json`, each finding carries `policy_matches: [{"id": "<policy id>", "is_blocked": true|false}]`.
  - `--output cli,json` writes only the CLI text to `--output-file-path`; use one format per run.

---

## [T15] Use Case: CLI Flag Parity (Production Gate)

**Requirement:** Verify `--policy-metadata-filter policy.label`, `--skip-check CKV*` and
`EVAL_TF_PLAN_AFTER_UNKNOWN=true` equivalents, so that only custom rules run (and block) when built-in rules
are skipped.

**Current Status:** ✅ **Supported**, with different flags than Checkov (validated: `t15.py`, 9/9 checks pass)

Unlike Checkov, where filtering, skipping and custom-only execution are client-side flags, cortexcli consumes
centrally managed **AppSec Policies**. These decide which rules are evaluated for a repository and whether a
match blocks or is only reported. The CLI flags below then narrow that set further for a given pipeline run.

### Flag parity

| Checkov | cortexcli v0.111 equivalent | Validated behaviour |
|---|---|---|
| `--policy-metadata-filter policy.label=X` | `--rule-metadata-filter rule.label=X` | `--policy-metadata-filter` doesn't exist. `--rule-metadata-filter` keeps only **custom** rules labelled X and drops other custom rules. **Built-in rules are not filtered** (still evaluated, report-only) |
| `--skip-check CKV*` | `--skip-rule "APPSEC_AWS_*,APPSEC2_AWS_*"`: one wildcard per **built-in** family in use (e.g. add `APPSEC_AZURE_*,APPSEC2_AZURE_*` for Azure) | Leaves only `APPSEC_CUSTOM_*` rules, which still block (exit 1) |
| `--skip-check CKV*` translated as `--skip-rule 'APPSEC*'` | ❌ **Don't use** | Also matches `APPSEC_CUSTOM_*`: nothing is evaluated and the gate never blocks (exit 0) |
| `EVAL_TF_PLAN_AFTER_UNKNOWN=true` | `--eval-tf-plan-after-unknown` or `CORTEX_CODE_EVAL_TF_PLAN_AFTER_UNKNOWN=true` (the legacy `EVAL_TF_PLAN_AFTER_UNKNOWN=true` is also honoured) | Attributes that are "known after apply" are treated as set |

**Notes on `--eval-tf-plan-after-unknown`:**

- **Where it matters:** only for values the provider **computes** at apply time, e.g. `aws_kms_key.rotation_period_in_days`,
  `aws_s3_bucket.arn`. Without the flag, an `exists` rule on such an attribute is a false positive.
- **Where it doesn't:** values that **reference** other resources (e.g. `kms_master_key_id = aws_kms_key.s3.arn`)
  are already resolved from the plan's `configuration` section, with or without the flag.

**To find the built-in families to skip:** run one baseline scan and collect the distinct prefixes of every
non-`APPSEC_CUSTOM_*` `check_id`.

> **Proof (from the validated lab run and its debug logs):**
>
> - `--rule-metadata-filter rule.label=t15_prod_gate` kept exactly the two labelled rules (both still
>   blocking, exit 1) while the tenant's 29 other custom-rule findings disappeared; the scanner debug log
>   shows the filter entering the scan start as `'rule_labels': ['t15_prod_gate']`.
> - The same job still reported 14 built-in findings — built-in rules are not filtered by this flag.
> - `--skip-rule "APPSEC2_AWS_*,APPSEC_AWS_*"` left 0 built-in findings; the debug log records the internal
>   translation, `should_skip_check CKV_AWS_103: True` (×72) — each `APPSEC_*` family maps to checkov
>   `CKV_*` checks inside the scanner.
> - `--skip-rule 'APPSEC*'` produced **0 findings of any kind** and exit 0 — the gate never fires.
> - After-unknown: without the flag, the rotation rule flagged `aws_kms_key.s3` (a false positive, the
>   value is `known after apply`); with `--eval-tf-plan-after-unknown`, with
>   `CORTEX_CODE_EVAL_TF_PLAN_AFTER_UNKNOWN=true` and with legacy `EVAL_TF_PLAN_AFTER_UNKNOWN=true` the
>   false positive cleared in three separate scans.
> - `--framework terraformplan` also restricts the scanners: the debug log shows `skipping scanner SECRETS
>   due to --framework/--skip-framework filters (allow=['TERRAFORMPLAN'])`. Add a separate pass without
>   `--framework` if secrets scanning is required.

### Required AppSec Policies

Scope both policies to the production repositories.

| Policy | Conditions | CI Code trigger actions | Result |
|---|---|---|---|
| A. Built-in advisory | `Finding Type = IAC_MISCONFIGURATION` | ☐ Block CI ☑ CLI Report | Built-in findings logged as advisory (non-blocking) |
| B. Custom gate | `Finding Type = IAC_MISCONFIGURATION` **AND** `AppSec Rule Label = <prod-gate label>` | ☑ Block CI ☑ CLI Report | Custom findings **block**, cortexcli exits 1 |

Policy A is what keeps built-in rules evaluated at all once policy B exists (see the common behaviour above).
Custom rules match both policies; any matching Block CI policy makes the finding blocking.

### Flow

```
                     CI/CD RUNNER WORKSPACE
 ┌────────────────────────────────────────────────────────────────────┐
 │ 1. terraform plan -out=tfplan.binary                               │
 │ 2. terraform show -json tfplan.binary > tfplan.json                │
 │ 3. cortexcli code scan --file tfplan.json                          │
 │      --framework terraformplan                                     │
 │      --repo-root-for-plan-enrichment "$(pwd)"                      │
 │      --repo-id <owner/repo> --branch <branch>                      │
 │      [--skip-rule "APPSEC_AWS_*,APPSEC2_AWS_*"]       (custom only)│
 │      [--rule-metadata-filter rule.label=<label>]      (label only) │
 │      [--eval-tf-plan-after-unknown]                                │
 └────────────────────────────────────────────────────────────────────┘
                              │ fetches policies in scope of --repo-id,
                              │ uploads findings + plan context
                              ▼
                 CORTEX CLOUD APPSEC POLICIES
 ┌────────────────────────────────────────────────────────────────────┐
 │ Rules evaluated = rules selected by CI-trigger policies whose      │
 │ scope covers the repo, minus --skip-rule / --rule-metadata-filter  │
 │                                                                    │
 │  A. Built-in (OOTB) rule matched                                   │
 │     ↳ Policy A: [ ] Block CI  [X] CLI Report                       │
 │     ↳ Logged to stdout as advisory (policy_matches.is_blocked=false)│
 │                                                                    │
 │  B. Custom rule (APPSEC_CUSTOM_*) with the gate label matched      │
 │     ↳ Policy B: [X] Block CI  [X] CLI Report                       │
 │     ↳ "✗ Block due to AppSec Policies"; cortexcli exits 1          │
 └────────────────────────────────────────────────────────────────────┘
```

### Validated production-gate command (custom rules only)

```bash
terraform plan -out=tfplan.binary
terraform show -json tfplan.binary > tfplan.json

cortexcli code scan \
  --file tfplan.json \
  --framework terraformplan \
  --repo-root-for-plan-enrichment "$(pwd)" \
  --repo-id "${REPO_ID}" \
  --branch "${BRANCH}" \
  --source "CORTEX_CLI" \
  --skip-rule "APPSEC_AWS_*,APPSEC2_AWS_*" \
  --rule-metadata-filter rule.label=<prod-gate label> \
  --eval-tf-plan-after-unknown
```

**Lab result:**

- **Built-ins skipped:** none were evaluated.
- **Unlabelled custom rules:** excluded.
- **False positive removed:** the "known after apply" one was cleared by `--eval-tf-plan-after-unknown`.
- **Gate:** only the real custom violation blocked (exit 1).
- **Source mapping:** findings were mapped back to `main.tf` line ranges and code blocks. `file_path` still
  reads `/tfplan.json`; `file_line_range` and `code_block` point into the `.tf` file.

Reference Documentation:

- [Cortex CLI Usage](https://cortex-docs.paloaltonetworks.com/cortex-cli/cortex-cli-usage)
- [Cortex CLI Application Security command-line reference](https://cortex-docs.paloaltonetworks.com/cortex-cli/cortex-cli-for-code-security/cortex-cli-application-security-command-line-reference)
- [Cortex Cloud Security Rules and Policies](https://cortex-docs.paloaltonetworks.com/cortex-xsiam/cloud-security/rules-and-policies)
- [Application Security Rules](https://cortex-docs.paloaltonetworks.com/application-security/application-security-posture-management-aspm/application-security-rules)
- [Unified Application Security Policies References](https://cortex-docs.paloaltonetworks.com/application-security/application-security-posture-management-aspm/unified-application-security-policies/references)
- [AppSec Rule API](https://cortex-docs.paloaltonetworks.com/cortex-cloud-api/aspm-cicd-and-application-security/rules?q=#delete-an-appsec-rule)
- [AppSec Policy API](https://cortex-docs.paloaltonetworks.com/xsiam-api/aspm-cicd-and-application-security/policies)
- [Issue Exclusion](https://cortex-docs.paloaltonetworks.com/cortex-xsiam/protect-your-endpoints/endpoint-security/install-and-manage-endpoints/set-up-endpoint-protection/set-up-endpoint-profiles-and-exception-rules/set-up-exception-profiles-and-rules/issue-exclusions)

---

## [T18] Use Case: Connected Terraform Resources

**Requirement:** Resolve relationships across resources in Terraform plans (e.g., Redis cache ↔ diagnostic
settings) so findings are not missed (TAC 04186936).

**Current Status:** ⚠️ **Partially Supported** (validated: `t18.py`, 8/10 checks pass; the 2 failures are the
cross-module relationship gap)

TAC 04186936 is an RFE, previously Prisma Cloud PANWRFE-I-1429. It reports two symptoms, which behave
differently in cortexcli v0.111:

| TAC symptom | Status in cortexcli v0.111 |
|---|---|
| 1. "Unable to scan nested modules → false negatives on Redis cache" | ✅ **Resolved.** See below |
| 2. "Unable to discover relationships between Redis cache and diagnostic settings" | ⚠️ **Resolved only when both resources are in the same module.** See below |

All scans were re-validated with full debug logging (`LOG_LEVEL=DEBUG` for the embedded scanner plus
`cortexcli --log --log-level debug`); the evidence quoted below is from those logs and from the JSON
results, archived per scan under `labs/t18/.ci/pipeline-<id>/<job>/`.

### Symptom 1: nested modules are scanned (resolved)

- **Local modules:** Redis caches in nested local modules are scanned in every mode: plan, plan + enrichment,
  directory, with or without `--deep-analysis`.

  > **Proof:** the connection rule and built-in rules report findings on
  > `module.platform.module.redis_unmonitored.azurerm_redis_cache.this` (two module levels deep) in every
  > mode, and the debug logs list every nested resource as a scanned asset
  > (`generate_asset_strong_id: module.platform.module.…`).
- **Module variables:** values passed through module variables are resolved. The built-in public network
  access rule (`APPSEC_AZURE_89`) fires on a nested cache whose `public_network_access_enabled = true` comes
  from a module variable, and only on that cache.

  > **Proof:** lab check "Nested modules are scanned …" passes in all five modes; `results.json` shows
  > `APPSEC_AZURE_89` on `redis_unmonitored` only, although all five caches share the same module code and
  > only differ in the variable value passed in.
- **External modules, directory scans:** `--download-external-modules` downloads registry and Git modules to
  `.external_modules` (or `--external-modules-download-path`), **including modules nested inside them**.
  Their resources are then scanned. Validated with the registry module `claranet/redis/azurerm`, which nests
  `claranet/diagnostic-settings/azurerm`. It needs outbound access to the Terraform Registry and GitHub.

  > **Proof:** after the scan, `.external_modules/github.com/claranet/terraform-azurerm-redis/…` and
  > `…/terraform-azurerm-diagnostic-settings/…` exist on disk, and 28 of the scan's 30 findings point at
  > resources inside them (e.g. `APPSEC2_AZURE_1 module.redis_external.azurerm_storage_account.main
  > /.external_modules/github.com/claranet/terraform-azurerm-redis/…/r-redis.tf`).
- **External modules, plan scans (new finding):** a plan scan needs **no** `--download-external-modules` at
  all. `terraform init` resolves registry/Git modules itself, so their resources — including resources of
  modules nested inside them — are already expanded in `tfplan.json` and get scanned like any local resource.

  > **Proof:** `terraform plan` of `labs/t18/external` lists
  > `module.redis_external.azurerm_redis_cache.main` and
  > `module.redis_external.module.diagnostics.azurerm_monitor_diagnostic_setting.main[0]` in
  > `resource_changes`, and the plan scan (without any download flag) returns findings on those addresses.

### Symptom 2: relationship discovery (partially resolved)

This was validated with a custom IaC **connection** rule:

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

Is the Redis cache recognised as connected to its diagnostic setting?

| Where the diagnostic setting is defined | Plan scan (with or without enrichment / `--deep-analysis`) | Directory scan (with or without `--deep-analysis`) |
|---|---|---|
| Same module as the cache (root or child module) | ✅ connected | ✅ connected |
| Parent module, `target_resource_id = module.<child>.id` | ❌ not connected (false positive) | ✅ connected |
| Sibling module, cache ID passed via module output → variable (the TAC pattern) | ❌ not connected (false positive) | ❌ not connected (false positive) |
| Nested child module of an external registry module (claranet/redis → claranet/diagnostic-settings) | ❌ not connected (false positive) | ✅ connected |

**Impact:** when the relationship isn't discovered, a correctly monitored cache is reported, and blocks if
the rule is in a Block CI policy, as having no diagnostic setting.

> **Proof (connection-rule matrix, printed by `t18.py` on every run):**
>
> ```text
> mode                      control       bundle       parent      sibling  unmonitored
> plan                 connected OK connected OK   flagged XX   flagged XX   flagged OK
> plan-enriched        connected OK connected OK   flagged XX   flagged XX   flagged OK
> plan-enriched-deep   connected OK connected OK   flagged XX   flagged XX   flagged OK
> directory            connected OK connected OK connected OK   flagged XX   flagged OK
> directory-deep       connected OK connected OK connected OK   flagged XX   flagged OK
> ```
>
> And for the external registry module: the plan scan flags
> `module.redis_external.azurerm_redis_cache.main` (false positive) while the directory scan with
> `--download-external-modules` reports it as connected.

### Root cause (from the debug logs)

Running the same scans with scanner debug logging (`LOG_LEVEL=DEBUG`) shows **why**: the two scan families
build different resource graphs from the same infrastructure.

| Scan | Graph construction logged by the scanner |
|---|---|
| plan (any variant) | `[TerraformLocalGraph] created 12 vertices` / `created 20 edges` — no further graph passes |
| directory (any variant) | `Building graph from parsed module` → `created 44 vertices` / `created 68 edges` → `Building cross variable edges` → `Rendering variables, graph has 44 vertices and 68 edges` |
| external scenario, plan | `created 4 vertices` / **`created 0 edges`** |
| external scenario, directory | `created 103 vertices` / `created 147 edges` |

- The **directory graph** includes variables, outputs and module calls as vertices (44 vertices for 11
  resources) and runs a *cross-variable edge* pass that connects references across one module boundary —
  which is why the `parent` layout resolves there.
- The **plan graph** contains only resources and providers (12 vertices for the same code) and never runs
  that pass. Any `target_resource_id` that travels through a module output or variable produces **no edge**,
  so `parent`, `sibling` and the external module are all false positives. In the external scenario every
  reference crosses a module boundary, so its plan graph literally has **zero edges**.
- Neither family resolves the sibling pattern's **two-hop chain** (module output → parent input → module
  variable), so `sibling` fails even in directory scans.

### The failure is silent

There is **no explicit signal** when a reference isn't resolved:

- `results.json` contains `parsing_errors: null` in every scan mode — no parsing error is reported.
- The debug logs contain no "unresolved reference" / "could not resolve" warning for the sibling layout.
- Both sibling resources **are** scanned: they appear in `tfplan.json` (the scanner's input) and in the
  scanner's debug asset log (`generate_asset_strong_id: module.platform.module.redis_diagnostics.…`), yet
  the connection rule still fires on the sibling cache.

The only observable symptom is the wrong verdict itself. Don't expect the CLI to warn when a connection
rule silently fails to link resources.

### What `--deep-analysis` does and doesn't do

`--deep-analysis` ($CORTEX_CODE_DEEP_ANALYSIS) is a boolean flag. Used correctly (no value):

- **Findings:** the plan scan returns an **identical** set of (rule, resource) findings with and without it.
  The same is true for directory scans. It **doesn't** link a diagnostic setting to a Redis cache across module
  boundaries.
- **Graph:** the debug logs show the same graph with and without it (12 vertices / 20 edges for the plan
  scan, 44 / 68 for the directory scan) — it adds no vertices and no edges.
- **Source mapping:** combined with `--repo-root-for-plan-enrichment`, it **removes** the `.tf` source mapping
  (2/28 findings mapped, versus 28/28 without it). See T19.

### Recommended commands today

**Plan scan** (resolved values; same-module relationships; external modules come in through the plan itself,
no download flag needed):

```bash
cortexcli code scan \
  --file tfplan.json \
  --framework terraformplan \
  --repo-root-for-plan-enrichment "$(pwd)" \
  --repo-id "${REPO_ID}" --branch "${BRANCH}" --source "CORTEX_CLI"
```

**Source scan** (resolves parent ↔ child relationships, and pulls in remote modules):

```bash
cortexcli code scan \
  --directory . \
  --framework terraform \
  --download-external-modules \
  --repo-id "${REPO_ID}" --branch "${BRANCH}" --source "CORTEX_CLI"
```

To capture debug evidence for a support case, prefix the scan with the global log flags and set the
scanner's log level:

```bash
LOG_LEVEL=DEBUG cortexcli --log --log-level debug code scan …
# wrapper log: ~/.cortexcli/cortexcli-log/cortexcli-<id>.log
# scanner debug (graph construction, assets, rules) is printed to stderr
```

### Workarounds until the RFE is delivered

- **Same module:** define each `azurerm_monitor_diagnostic_setting` in the same module as the resource it
  monitors. This is the only layout resolved in every scan mode.
- **Parent module:** if the diagnostic setting lives in a parent module, use a directory (source) scan for the
  relationship rule.
- **External registry modules:** for relationship rules, scan as a directory with
  `--download-external-modules`. In plan scans, relationships spanning the registry module's nested modules
  are false positives (same limitation as above).
- **Sibling modules:** relationship rules will produce false positives. Keep such rules in a report-only
  policy, or handle exceptions per resource, until fixed.
- **Escalate** the RFE using `t18.py` as a self-contained reproducer. It runs a real `terraform plan` with a
  mocked Azure identity and needs no Azure subscription.

Reference Documentation:

- [Cortex CLI Application Security command-line reference](https://cortex-docs.paloaltonetworks.com/cortex-cli/cortex-cli-for-code-security/cortex-cli-application-security-command-line-reference)
- [Application Security Rules](https://cortex-docs.paloaltonetworks.com/application-security/application-security-posture-management-aspm/application-security-rules)
- [AppSec Rule API](https://cortex-docs.paloaltonetworks.com/xsiam-api/aspm-cicd-and-application-security/rules)

---

## [T19] Use Case: Terraform Plan Deep Scan

(New Requirement)

**Requirement:** Scan `tfplan.json` together with the Terraform source files so findings reflect resolved
plan values.

**Current Status:** ✅ **Supported** with `--repo-root-for-plan-enrichment`. ⚠️ Don't add `--deep-analysis`
(validated: `t19.py`, 7/8 checks pass; the failure is the `--deep-analysis` mapping gap)

### How it works

A static `.tf` scan only sees defaults and unevaluated expressions. cortexcli scans the compiled JSON plan
(`--framework terraformplan`), where variables, `for_each` expansions, conditionals and provider-level defaults
are already resolved. `--repo-root-for-plan-enrichment` maps each finding back to the original `.tf` resource
block and line range, including `for_each` instances. `file_path` still reports `/tfplan.json`; the
`file_line_range` and `code_block` come from the `.tf` file.

**Validated with variables applied only at plan time** (`-var-file=prod.tfvars`, not auto-loaded):

| Value resolved from the plan | Plan scan | Static `.tf` scan |
|---|---|---|
| `for_each` over a map from `prod.tfvars` (3 buckets, one public) | ✅ flags only `aws_s3_bucket_public_access_block.this["assets"]` | ❌ misses the `assets` bucket (false negative) |
| Conditional `environment == "prod" ? "Enabled" : "Suspended"` | ✅ versioning `Enabled` (pass) | ❌ evaluates the default `dev` (false positive) |
| Provider `default_tags` → `tags_all` | ✅ `Owner` tag present (pass) | ❌ not visible (false positive) |

**Known gap with `--deep-analysis`:** adding `--deep-analysis` (or `--deep-analysis=true`) to an enriched plan
scan keeps the same findings, but **loses the `.tf` line ranges and code blocks** (2/72 findings mapped,
versus 72/72 without it). It also adds no cross-resource findings (see T18). Leave it out until the gap is
fixed.

> **Proof (from the validated lab run):**
>
> - `terraform plan` with `prod.tfvars` produced 9 resources (3 × `for_each`); the plan scan flagged exactly
>   `aws_s3_bucket_public_access_block.this["assets"]` and nothing else — per-instance resolution.
> - Enriched scan: the finding maps to `main.tf:51-58`
>   (`resource "aws_s3_bucket_public_access_block" "this" {`). The same scan with `--deep-analysis`:
>   `/tfplan.json:[0, 0]`, `code_block=False` — the mapping is gone with identical findings.
> - Static directory scan of the same code: **misses** the public `assets` bucket entirely (false negative)
>   and **falsely flags** the Owner-tag and versioning rules on `logs` — it can't see `default_tags` or the
>   prod conditional.
> - Debug logs: all plan scans build the same resource graph (`10 vertices, 12 edges`) with or without
>   `--deep-analysis`; the static scan builds a different one (`9 vertices, 9 edges`) from the raw `.tf`.

> ⚠️ **`--deep-analysis true` (the doc's syntax) can silently disable the gate.** In the lab, the stray
> `true` ended flag parsing, `--repo-id`/`--output-file-path` were discarded, the scan ran with
> `AppSec rules → 0`, wrote no results file and **exited 0**. An earlier run of the identical command
> instead failed loudly (exit 2, ``Input `repo-id` is missing``), so the failure mode is not even stable.
> Both are recorded by the lab's `plan-deep-scan-space-true` job.

### CI/CD pipeline implementation (validated)

```bash
# 1. Initialize and generate the Terraform binary plan (with the environment's variables)
terraform init
terraform plan -var-file=prod.tfvars -out=tfplan.binary

# 2. Convert the binary plan to JSON
terraform show -json tfplan.binary > tfplan.json

# 3. Run Cortex CLI with plan enrichment mapped to the source files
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
```

**Notes:**

- **Run location:** run step 3 from the Terraform root, i.e. the directory passed to
  `--repo-root-for-plan-enrichment`, which also holds `tfplan.json`.
- **Unknown values:** add `--eval-tf-plan-after-unknown` if rules check attributes the provider computes at
  apply time (see T15).
- **Exit code:** 1 only when a finding matches a Block CI policy in scope of the repo id. Built-in findings
  covered by a report-only policy don't fail the job.

Reference Documentation:

- [Cortex CLI Application Security command-line reference](https://cortex-docs.paloaltonetworks.com/cortex-cli/cortex-cli-for-code-security/cortex-cli-application-security-command-line-reference)
- [Cortex CLI Usage for Application Security](https://cortex-docs.paloaltonetworks.com/cortex-cli/cortex-cli-for-code-security/cortex-cli-usage-for-application-security)

---

## [T29] Use Case: Soft-Fail vs. Hard-Fail by Label

**Requirement:** Run separate pipeline passes using label sets (e.g., `canada_sf` vs. `canada_hf`) so soft-fail
findings are reported and hard-fail findings block.

**Current Status:** ✅ **Supported**, either in a single pass or in two passes (validated: `t29.py`,
10/10 checks pass)

### Architecture

**Labels:** `canada_sf` and `canada_hf` are assigned to rules under *Modules → Application Security →
AppSec Rules*, or via the API:

- `POST /public_api/appsec/v1/rules` with `"labels": ["canada_hf"]` for custom rules.
- `PATCH /public_api/appsec/v1/rules/{ruleId}` for out-of-the-box rules, where adding labels is the only
  modification allowed.

**Policies:** enforcement comes from two AppSec Policies. Both have only the **CI Code** trigger enabled and
are scoped to the relevant repositories.

| Policy | Conditions | CI Code trigger actions | Behaviour |
|---|---|---|---|
| `canada_sf` soft-fail | `Finding Type = IAC_MISCONFIGURATION` **AND** `AppSec Rule Label = canada_sf` | ☐ Block CI ☑ CLI Report | Reported, `is_blocked=false`, never fails the job |
| `canada_hf` hard-fail | `Finding Type = IAC_MISCONFIGURATION` **AND** `AppSec Rule Label = canada_hf` | ☑ Block CI ☑ CLI Report | "✗ Block due to AppSec Policies", `is_blocked=true`, exit 1 |

API example (`POST /public_api/appsec/v1/policies`; it returns `204` with no body):

```json
{
  "name": "canada_hf hard-fail (block CI)",
  "enabled": true,
  "conditions": {"AND": [
    {"SEARCH_FIELD": "Finding Type", "SEARCH_TYPE": "EQ", "SEARCH_VALUE": "IAC_MISCONFIGURATION"},
    {"SEARCH_FIELD": "AppSec Rule Label", "SEARCH_TYPE": "EQ", "SEARCH_VALUE": "canada_hf"}
  ]},
  "scope": {"AND": [{"SEARCH_FIELD": "repository_name", "SEARCH_TYPE": "CONTAINS", "SEARCH_VALUE": "<org/repo>"}]},
  "triggers": {
    "cicd":          {"isEnabled": true,  "actions": {"blockCicd": true, "reportCicd": true, "reportIssue": false}},
    "periodic":      {"isEnabled": false, "actions": {"reportIssue": false}},
    "pr":            {"isEnabled": false, "actions": {"blockPr": false, "reportIssue": false, "reportPrComment": false}},
    "ciImage":       {"isEnabled": false, "overrideIssueSeverity": null, "actions": {"blockCicd": false, "reportCicd": false, "reportIssue": false}},
    "imageRegistry": {"isEnabled": false, "overrideIssueSeverity": null, "actions": {"reportIssue": false}},
    "ide":           {"isEnabled": false, "actions": {"reportIde": false}},
    "preReceive":    {"isEnabled": false, "actions": {"blockPreReceive": false, "reportPreReceive": false}}
  }
}
```

For the soft-fail policy, use `"canada_sf"` and `"blockCicd": false`. To apply a policy to every repository,
set `"scope": {}`.

### CI/CD pipeline execution options

**Option A: single pass (recommended).** One scan reports `canada_sf` findings and blocks on `canada_hf`
findings. It exits 1 only if a `canada_hf` rule matched.

```bash
cortexcli code scan \
  --directory . \
  --repo-id "${REPO_ID}" \
  --branch "${BRANCH}" \
  --source "CORTEX_CLI"
```

**Option B: separate pipeline passes (exact multi-stage parity).** Use this when the workflow needs isolated
advisory and blocking stages.

```bash
# PASS 1: advisory soft-fail pass. Always exits 0 and reports canada_sf AND canada_hf findings.
# --soft-fail is a GLOBAL flag: it must come before "code scan".
cortexcli --soft-fail code scan \
  --directory . \
  --repo-id "${REPO_ID}" \
  --branch "${BRANCH}" \
  --source "CORTEX_CLI" \
  --output cli

# PASS 2: hard-fail blocking pass. Lists only blocking (canada_hf) findings;
# exits 1 if any exist, 0 otherwise.
cortexcli code scan \
  --directory . \
  --repo-id "${REPO_ID}" \
  --branch "${BRANCH}" \
  --source "CORTEX_CLI" \
  --blocked-only
```

**Option C: label-isolated passes.** Each pass evaluates exactly one label set.

```bash
# canada_sf only: reported, exit 0
cortexcli code scan --directory . --repo-id "${REPO_ID}" --branch "${BRANCH}" --source "CORTEX_CLI" \
  --rule-metadata-filter rule.label=canada_sf

# canada_hf only: blocks, exit 1 on any match
cortexcli code scan --directory . --repo-id "${REPO_ID}" --branch "${BRANCH}" --source "CORTEX_CLI" \
  --rule-metadata-filter rule.label=canada_hf
```

`--rule-metadata-filter` only filters **custom** rules. Built-in rules covered by a policy are still evaluated
(see T15).

### Validated results

| Scenario | Exit | Output |
|---|---|---|
| Option A, violations of both label sets | 1 | `canada_hf` = BLOCK, `canada_sf` = report |
| Option B Pass 1 (`cortexcli --soft-fail code scan`) | 0 | Both label sets reported |
| Option B Pass 1 written as `code scan … --soft-fail` | 2 | `flag provided but not defined: -soft-fail` |
| Option B Pass 2 (`--blocked-only`) | 1 | Only `canada_hf` findings |
| Option C `rule.label=canada_sf` / `rule.label=canada_hf` | 0 / 1 | Only the selected label set |
| After fixing the `canada_hf` violations: Pass 1 / Pass 2 | 0 / 0 | `canada_sf` still reported; nothing blocking |

> **Proof (from the debug logs of the validated run):**
>
> - `--soft-fail` is implemented in the Go wrapper as **exit-code suppression after** the scan and policy
>   evaluation finished: `applyExitCodeSuppression: shouldSoftFail=true … exitCode=1` →
>   `suppressing error due to soft-fail`. Findings, `is_blocked` flags and platform uploads are identical
>   to a blocking run — only the process exit code changes, so the advisory pass loses no information.
> - `--rule-metadata-filter rule.label=canada_sf` enters the scan start as `'rule_labels': ['canada_sf']`
>   (same mechanism as T15), and the pass returned exactly the two `canada_sf` rules.
> - Directory scans without `--framework` run two scanners, `scanner_names: ['SECRETS', 'IAC']`, so these
>   passes also cover secrets by default.

Reference Documentation:

- [Cortex CLI Usage](https://cortex-docs.paloaltonetworks.com/cortex-cli/cortex-cli-usage)
- [Cortex CLI common command-line reference](https://cortex-docs.paloaltonetworks.com/cortex-cli/cortex-cli-common-command-line-reference-guide)
- [Cortex Cloud Security Rules and Policies](https://cortex-docs.paloaltonetworks.com/cortex-xsiam/cloud-security/rules-and-policies)
- [Application Security Rules](https://cortex-docs.paloaltonetworks.com/application-security/application-security-posture-management-aspm/application-security-rules)
- [Unified Application Security Policies References](https://cortex-docs.paloaltonetworks.com/application-security/application-security-posture-management-aspm/unified-application-security-policies/references)
- [AppSec Rule API](https://cortex-docs.paloaltonetworks.com/cortex-cloud-api/aspm-cicd-and-application-security/rules?q=#delete-an-appsec-rule)
- [AppSec Policy API](https://cortex-docs.paloaltonetworks.com/xsiam-api/aspm-cicd-and-application-security/policies)
