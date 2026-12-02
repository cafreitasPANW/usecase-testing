"""Shared harness for the Cortex CLI customer use-case labs (t15, t18, t19, t29).

Each lab:
  1. provisions its own AppSec custom rules + AppSec policies through the Cortex public API,
     scoped to a dedicated CLI repo id so it never affects other repositories' CI policy decisions,
  2. runs a mocked CI/CD pipeline locally (jobs are plain bash scripts with CI-style variables),
  3. asserts the observed exit codes / findings against the use-case requirement,
  4. tears everything down (unless --keep).

Credentials are read from ./cortex.env (CORTEX_API_BASE_URL, CORTEX_API_KEY, CORTEX_API_KEY_ID);
real environment variables take precedence.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LABS = ROOT / "labs"
TF_PLUGIN_CACHE = LABS / ".terraform-plugin-cache"

GREEN, RED, YELLOW, CYAN, BOLD, DIM, RESET = (
    ("\033[32m", "\033[31m", "\033[33m", "\033[36m", "\033[1m", "\033[2m", "\033[0m")
    if sys.stdout.isatty() else ("",) * 7
)

ALL_TRIGGERS_OFF = {
    "periodic": {"isEnabled": False, "actions": {"reportIssue": False}},
    "pr": {"isEnabled": False, "actions": {"blockPr": False, "reportIssue": False, "reportPrComment": False}},
    "ciImage": {"isEnabled": False, "overrideIssueSeverity": None,
                "actions": {"blockCicd": False, "reportCicd": False, "reportIssue": False}},
    "imageRegistry": {"isEnabled": False, "overrideIssueSeverity": None, "actions": {"reportIssue": False}},
    "ide": {"isEnabled": False, "actions": {"reportIde": False}},
    "preReceive": {"isEnabled": False, "actions": {"blockPreReceive": False, "reportPreReceive": False}},
}


def load_env() -> dict[str, str]:
    env: dict[str, str] = {}
    env_file = ROOT / "cortex.env"
    if env_file.exists():
        for line in env_file.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip('"').strip("'")
    for k in ("CORTEX_API_BASE_URL", "CORTEX_API_KEY", "CORTEX_API_KEY_ID"):
        if os.environ.get(f"LAB_{k}"):
            env[k] = os.environ[f"LAB_{k}"]
    missing = [k for k in ("CORTEX_API_BASE_URL", "CORTEX_API_KEY", "CORTEX_API_KEY_ID") if not env.get(k)]
    if missing:
        sys.exit(f"Missing {missing}: create {env_file} or export LAB_<NAME> variables")
    return env


# --------------------------------------------------------------------------------------------
# Cortex public API
# --------------------------------------------------------------------------------------------
class CortexAPI:
    def __init__(self, base_url: str, key: str, key_id: str):
        self.base_url, self.key, self.key_id = base_url.rstrip("/"), key, key_id

    def request(self, method: str, path: str, body=None, query: dict | None = None, retries: int = 3):
        url = self.base_url + path
        if query:
            url += "?" + urllib.parse.urlencode(query, doseq=True)
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Authorization": self.key, "x-xdr-auth-id": self.key_id,
                   "Content-Type": "application/json", "Accept": "application/json"}
        for attempt in range(retries):
            req = urllib.request.Request(url, data=data, method=method, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    raw = resp.read().decode()
                    return resp.status, (json.loads(raw) if raw.strip() else None)
            except urllib.error.HTTPError as e:
                raw = e.read().decode()
                if e.code in (429, 500, 502, 503, 504) and attempt < retries - 1:
                    time.sleep(2 * (attempt + 1))
                    continue
                try:
                    return e.code, json.loads(raw)
                except ValueError:
                    return e.code, raw

    def _ok(self, method, path, body=None, query=None, expect=(200, 201, 204)):
        status, payload = self.request(method, path, body, query)
        if status not in expect:
            raise RuntimeError(f"{method} {path} -> HTTP {status}: {payload}")
        return payload

    # Rules ---------------------------------------------------------------------------------
    def list_custom_rules(self) -> list[dict]:
        rules, offset = [], 0
        while offset is not None:
            page = self._ok("GET", "/public_api/appsec/v1/rules",
                            query={"isCustom": "true", "limit": 100, "offset": offset})
            rules += page.get("rules", [])
            offset = page.get("nextOffset")
        return rules

    def create_rule(self, body: dict) -> dict:
        return self._ok("POST", "/public_api/appsec/v1/rules", body)

    def delete_rule(self, rule_id: str):
        return self._delete_if_exists(f"/public_api/appsec/v1/rules/{rule_id}")

    # Policies ------------------------------------------------------------------------------
    def list_custom_policies(self) -> list[dict]:
        return self._ok("GET", "/public_api/appsec/v1/policies", query={"isCustom": "true"})

    def create_policy(self, body: dict) -> dict:
        self._ok("POST", "/public_api/appsec/v1/policies", body)
        # Create returns 204 without a body: resolve the new policy by its unique name.
        for _ in range(10):
            for p in self.list_custom_policies():
                if p["name"] == body["name"]:
                    return p
            time.sleep(1)
        raise RuntimeError(f"Policy {body['name']!r} was created but could not be found")

    def delete_policy(self, policy_id: str):
        return self._delete_if_exists(f"/public_api/appsec/v1/policies/{policy_id}")

    def _delete_if_exists(self, path: str):
        """DELETE that tolerates already-gone objects. The API reports those as 404 or as
        422 BadParamsError with a '... not found' message (seen for policies)."""
        status, payload = self.request("DELETE", path)
        if status in (200, 204, 404) or (status == 422 and "not found" in str(payload).lower()):
            return payload
        raise RuntimeError(f"DELETE {path} -> HTTP {status}: {payload}")


def iac_rule_body(name: str, definition: str, labels: list[str], severity="HIGH", category="STORAGE",
                  sub_category="PERMISSIONS", description="", remediation="") -> dict:
    return {
        "name": name,
        "description": description or name,
        "severity": severity,
        "labels": labels,
        "scanner": "IAC",
        "category": category,
        "subCategory": sub_category,
        "frameworks": [{"name": "TERRAFORM", "definition": definition,
                        "remediationDescription": remediation or None}],
    }


def iac_policy_body(name: str, repo_id: str, *, block: bool, report: bool = True, label: str | None = None,
                    description: str = "") -> dict:
    """CI-trigger-only AppSec policy for IaC findings, scoped to a single CLI repo id."""
    conditions = [{"SEARCH_FIELD": "Finding Type", "SEARCH_TYPE": "EQ", "SEARCH_VALUE": "IAC_MISCONFIGURATION"}]
    if label:
        conditions.append({"SEARCH_FIELD": "AppSec Rule Label", "SEARCH_TYPE": "EQ", "SEARCH_VALUE": label})
    return {
        "name": name,
        "description": description or name,
        "enabled": True,
        "conditions": {"AND": conditions},
        "scope": {"AND": [{"SEARCH_FIELD": "repository_name", "SEARCH_TYPE": "CONTAINS", "SEARCH_VALUE": repo_id}]},
        "triggers": {
            **ALL_TRIGGERS_OFF,
            "cicd": {"isEnabled": True, "actions": {"blockCicd": block, "reportCicd": report, "reportIssue": False}},
        },
    }


# --------------------------------------------------------------------------------------------
# cortexcli JSON results
# --------------------------------------------------------------------------------------------
@dataclass
class Finding:
    check_id: str
    resource: str
    file_path: str
    line_range: list
    severity: str
    blocked: bool
    policy_ids: list
    code_block: str = ""

    @property
    def is_custom(self) -> bool:
        return self.check_id.startswith("APPSEC_CUSTOM_")


def load_findings(path: Path) -> list[Finding] | None:
    if not path.exists() or path.stat().st_size == 0:
        return None
    data = json.loads(path.read_text())
    reports = data if isinstance(data, list) else [data]
    out = []
    for rep in reports:
        for c in (rep.get("results") or {}).get("failed_checks", []):
            matches = c.get("policy_matches") or []
            out.append(Finding(
                check_id=c.get("check_id", ""),
                resource=c.get("resource", ""),
                file_path=c.get("file_path", ""),
                line_range=c.get("file_line_range") or [],
                severity=c.get("severity", ""),
                blocked=any(m.get("is_blocked") for m in matches),
                policy_ids=[m.get("id") for m in matches],
                code_block="".join(c.get("code_block") or []) if isinstance(c.get("code_block"), list)
                else str(c.get("code_block") or ""),
            ))
    return out


# --------------------------------------------------------------------------------------------
# Mock CI/CD pipeline
# --------------------------------------------------------------------------------------------
@dataclass
class JobResult:
    name: str
    exit_code: int
    output: str
    artifacts: Path
    duration: float

    def findings(self, filename: str = "results.json") -> list[Finding] | None:
        return load_findings(self.artifacts / filename)


class MockPipeline:
    """Runs CI jobs locally as bash scripts, mimicking a GitLab/GitHub runner."""

    def __init__(self, lab: "Lab", workspace: Path, variables: dict[str, str]):
        self.lab = lab
        self.workspace = workspace
        self.pipeline_id = str(int(time.time()))
        self.artifacts_root = lab.lab_dir / ".ci" / f"pipeline-{self.pipeline_id}"
        self.artifacts_root.mkdir(parents=True, exist_ok=True)
        base = {k: v for k, v in os.environ.items() if not k.startswith(("CORTEX_", "CAS_"))}
        self.env = {
            **base,
            "CI": "true",
            "CI_PIPELINE_ID": self.pipeline_id,
            "CI_PROJECT_DIR": str(workspace),
            "CORTEX_API_BASE_URL": lab.env["CORTEX_API_BASE_URL"],
            "CORTEX_API_URL": lab.env["CORTEX_API_BASE_URL"],
            "CORTEX_API_KEY": lab.env["CORTEX_API_KEY"],
            "CORTEX_API_KEY_ID": lab.env["CORTEX_API_KEY_ID"],
            "TF_IN_AUTOMATION": "1",
            "TF_INPUT": "0",
            "TF_PLUGIN_CACHE_DIR": str(TF_PLUGIN_CACHE),
            **variables,
        }
        # The bundled AppSec scanner (pygit2) cannot locate macOS CA certificates on its own.
        if "SSL_CERT_FILE" not in self.env and Path("/etc/ssl/cert.pem").exists():
            self.env["SSL_CERT_FILE"] = "/etc/ssl/cert.pem"
        TF_PLUGIN_CACHE.mkdir(parents=True, exist_ok=True)
        self.results: dict[str, JobResult] = {}
        print(f"\n{BOLD}{CYAN}▶ Mock pipeline #{self.pipeline_id}{RESET}  workspace={workspace}")
        for k in sorted(variables):
            print(f"  {DIM}{k}={variables[k]}{RESET}")

    def job(self, name: str, script: str, *, stage: str = "test", allow_failure: bool = False,
            env: dict[str, str] | None = None, timeout: int = 1800) -> JobResult:
        artifacts = self.artifacts_root / name
        artifacts.mkdir(parents=True, exist_ok=True)
        job_env = {**self.env, "CI_JOB_NAME": name, "CI_JOB_STAGE": stage, "ARTIFACTS": str(artifacts), **(env or {})}
        print(f"\n{BOLD}┌─ [{stage}] {name}{RESET}")
        for line in script.strip().splitlines():
            print(f"{DIM}│ $ {line}{RESET}")
        start = time.time()
        for attempt in range(3):
            proc = subprocess.run(["bash", "-o", "pipefail", "-c", script], cwd=self.workspace, env=job_env,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)
            # Exit 2 + "process exited with error" = embedded scanner crash (transient, e.g. concurrent runs
            # sharing ~/.cortexcli). Usage/config errors also exit 2 but print an explanation, so they're kept.
            crashed = (proc.returncode == 2 and "process exited with error" in proc.stdout
                       and explain_cli_error(proc.stdout) == "accepted")
            if not crashed or attempt == 2:
                break
            print(f"│ {YELLOW}scanner crashed (exit 2) - retrying ({attempt + 1}/2){RESET}")
        duration = time.time() - start
        (artifacts / "job.log").write_text(proc.stdout)
        if self.lab.verbose:
            for line in proc.stdout.splitlines():
                print(f"│ {line}")
        else:
            interesting = [l for l in proc.stdout.splitlines()
                           if any(t in l for t in ("Block due", "Policy:", "Total:", "AppSec rules", "Error", "ERROR",
                                                   "flag provided", "Incorrect Usage", "Plan:"))]
            for line in interesting[:12]:
                print(f"│ {line.strip()}")
        colour = GREEN if proc.returncode == 0 else (YELLOW if allow_failure else RED)
        status = "passed" if proc.returncode == 0 else ("failed (allowed)" if allow_failure else "failed")
        print(f"└─ {colour}exit={proc.returncode} {status}{RESET} ({duration:.0f}s)  log: {artifacts / 'job.log'}")
        res = JobResult(name, proc.returncode, proc.stdout, artifacts, duration)
        self.results[name] = res
        return res


# --------------------------------------------------------------------------------------------
# Lab lifecycle + assertions
# --------------------------------------------------------------------------------------------
@dataclass
class Check:
    name: str
    passed: bool
    detail: str
    informational: bool = False


class Lab:
    def __init__(self, lab_id: str, title: str, requirement: str, repo_id: str, argv=None):
        parser = argparse.ArgumentParser(description=f"[{lab_id}] {title}")
        parser.add_argument("--keep", action="store_true", help="keep the AppSec rules/policies after the run")
        parser.add_argument("--cleanup-only", action="store_true", help="delete leftover lab rules/policies and exit")
        parser.add_argument("-v", "--verbose", action="store_true", help="stream full job logs")
        self.args = parser.parse_args(argv)
        self.verbose = self.args.verbose
        self.lab_id, self.title, self.requirement, self.repo_id = lab_id, title, requirement, repo_id
        self.prefix = f"LAB-{lab_id.upper()} "
        self.lab_dir = LABS / lab_id.lower()
        self.env = load_env()
        self.api = CortexAPI(self.env["CORTEX_API_BASE_URL"], self.env["CORTEX_API_KEY"], self.env["CORTEX_API_KEY_ID"])
        self.rules: dict[str, dict] = {}
        self.policies: dict[str, dict] = {}
        self.checks: list[Check] = []

    # context manager ------------------------------------------------------------------------
    def __enter__(self):
        print(f"{BOLD}{'=' * 100}\n[{self.lab_id.upper()}] {self.title}\n{'=' * 100}{RESET}")
        print(f"Requirement: {self.requirement}")
        print(f"Tenant: {self.env['CORTEX_API_BASE_URL']}  (key id {self.env['CORTEX_API_KEY_ID']})")
        print(f"Repo id / policy scope: {self.repo_id}")
        self.purge_leftovers()
        if self.args.cleanup_only:
            sys.exit(0)
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.args.keep:
            print(f"\n{YELLOW}--keep set: leaving {len(self.rules)} rules / {len(self.policies)} policies "
                  f"(prefix {self.prefix!r}); run with --cleanup-only to remove them.{RESET}")
        else:
            self.teardown()
        return False

    def purge_leftovers(self):
        stale_p = [p for p in self.api.list_custom_policies() if p["name"].startswith(self.prefix)]
        stale_r = [r for r in self.api.list_custom_rules() if r["name"].startswith(self.prefix)]
        for p in stale_p:
            self.api.delete_policy(p["id"])
        for r in stale_r:
            self.api.delete_rule(r["id"])
        if stale_p or stale_r:
            print(f"{DIM}Removed leftovers from previous runs: {len(stale_p)} policies, {len(stale_r)} rules{RESET}")

    def teardown(self):
        print(f"\n{BOLD}Teardown{RESET}")
        for key, p in self.policies.items():
            self.api.delete_policy(p["id"])
            print(f"  deleted policy {p['name']}")
        for key, r in self.rules.items():
            self.api.delete_rule(r["id"])
            print(f"  deleted rule   {r['id']} ({r['name']})")

    # provisioning ---------------------------------------------------------------------------
    def create_rule(self, key: str, title: str, definition: str, labels: list[str], **kw) -> dict:
        rule = self.api.create_rule(iac_rule_body(self.prefix + title, definition, labels, **kw))
        self.rules[key] = rule
        print(f"  {GREEN}+ rule{RESET}   {rule['id']}  labels={labels}  \"{title}\"")
        return rule

    def create_policy(self, key: str, title: str, *, block: bool, report: bool = True, label: str | None = None) -> dict:
        body = iac_policy_body(self.prefix + title, self.repo_id, block=block, report=report, label=label)
        pol = self.api.create_policy(body)
        self.policies[key] = pol
        actions = f"blockCicd={block} reportCicd={report}"
        print(f"  {GREEN}+ policy{RESET} {pol['id']}  [{actions}] label={label or '*'}  \"{title}\"")
        return pol

    def pipeline(self, workspace: Path, variables: dict[str, str]) -> MockPipeline:
        return MockPipeline(self, workspace, variables)

    # assertions -----------------------------------------------------------------------------
    def check(self, name: str, passed: bool, detail: str = "", informational: bool = False) -> bool:
        self.checks.append(Check(name, bool(passed), detail, informational))
        return bool(passed)

    def report(self) -> int:
        print(f"\n{BOLD}{'=' * 100}\n[{self.lab_id.upper()}] RESULTS — {self.title}\n{'=' * 100}{RESET}")
        for c in self.checks:
            if c.informational:
                tag = f"{CYAN}INFO{RESET}"
            else:
                tag = f"{GREEN}PASS{RESET}" if c.passed else f"{RED}FAIL{RESET}"
            print(f" [{tag}] {c.name}")
            if c.detail:
                for line in c.detail.splitlines():
                    print(f"        {DIM}{line}{RESET}")
        hard = [c for c in self.checks if not c.informational]
        failed = [c for c in hard if not c.passed]
        verdict = f"{GREEN}LAB PASSED{RESET}" if not failed else f"{RED}LAB FAILED ({len(failed)} checks){RESET}"
        print(f"\n{BOLD}{verdict}{RESET}  {len(hard) - len(failed)}/{len(hard)} assertions passed, "
              f"{len(self.checks) - len(hard)} informational")
        summary = {
            "lab": self.lab_id, "title": self.title, "requirement": self.requirement, "repo_id": self.repo_id,
            "passed": not failed,
            "checks": [c.__dict__ for c in self.checks],
            "rules": {k: v["id"] for k, v in self.rules.items()},
            "policies": {k: v["id"] for k, v in self.policies.items()},
        }
        out = self.lab_dir / ".ci" / "last-run-summary.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(summary, indent=2))
        print(f"Summary written to {out}")
        return 0 if not failed else 1


def explain_cli_error(output: str) -> str:
    """Explain why a documented cortexcli command line was rejected (cortexcli v0.111 behaviour)."""
    if "flag provided but not defined" in output:
        flag = re.search(r"flag provided but not defined: (\S+)", output)
        return f"flag {flag.group(1) if flag else ''} is not defined for this (sub)command"
    if "is missing" in output and "Input" in output:
        return ("a boolean flag was given a separate value (e.g. `--deep-analysis true`): the value ends flag "
                "parsing and every later flag is ignored -> use `--deep-analysis` / `--deep-analysis=true`")
    if "INVALID_INPUT" in output or "Invalid configuration" in output or "Input should be" in output:
        return "`--framework terraform_plan` rejected -> use `--framework terraformplan`"
    return "accepted"


def parse_cli_checks(text: str) -> list[tuple[str, str]]:
    """Extract (check_id, resource) pairs from `--output cli` text."""
    out, current = [], None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("Check: "):
            current = line[len("Check: "):].split(":", 1)[0].strip()
        elif line.startswith("FAILED for resource:") and current:
            out.append((current, line.split(":", 1)[1].strip()))
    return out


def fmt_findings(findings: list[Finding] | None, rule_names: dict[str, str] | None = None) -> str:
    if findings is None:
        return "(no JSON results produced)"
    if not findings:
        return "(no failed checks)"
    rule_names = rule_names or {}
    lines = []
    for f in sorted(findings, key=lambda x: (not x.is_custom, x.check_id, x.resource)):
        name = rule_names.get(f.check_id, "")
        lines.append(f"{'BLOCK ' if f.blocked else 'report'} {f.check_id:<52} {f.resource:<70} "
                     f"{f.file_path}:{'-'.join(map(str, f.line_range))} {name}")
    return "\n".join(lines)


def require_tools(*tools: str):
    missing = [t for t in tools if not shutil.which(t)]
    if missing:
        sys.exit(f"Missing required tools on PATH: {missing}")


# --------------------------------------------------------------------------------------------
# Debug logging (all labs)
# --------------------------------------------------------------------------------------------
# LOG_LEVEL=DEBUG makes the embedded (checkov-based) scanner print its debug log - graph
# construction, scanned assets, rule evaluation - to stderr, i.e. into the job.log. The
# `cortexcli --log --log-level debug` global flags (part of each lab's scan command) additionally
# write the Go wrapper's own debug log to ~/.cortexcli/cortexcli-log/.
DEBUG_ENV = {"LOG_LEVEL": "DEBUG"}


def scan_script(scan_cmd: str, pre: str = "", post: str = "") -> str:
    """Wrap one scan command: run it, save the Go wrapper's --log file into the job's artifacts
    as wrapper-debug.log, and preserve the scan's exit code as the job's exit code."""
    return f"""{pre}{scan_cmd}
rc=$?
cp "$(ls -t "$HOME"/.cortexcli/cortexcli-log/cortexcli-*.log 2>/dev/null | head -1)" "$ARTIFACTS/wrapper-debug.log" 2>/dev/null
{post}exit $rc
"""


GRAPH_LOG = re.compile(r"\[TerraformLocalGraph\] created (\d+) (vertices|edges)")


def graph_stats(job_output: str) -> str:
    """Extract '[TerraformLocalGraph] created N vertices/edges' pairs from the scanner debug log."""
    pairs = [f"{n} {kind}" for n, kind in GRAPH_LOG.findall(job_output)]
    return ", ".join(pairs) if pairs else "(no graph log lines found)"
