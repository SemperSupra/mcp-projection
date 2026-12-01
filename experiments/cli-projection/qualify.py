"""Public synthetic authorization oracle and credential-free CLI census.

Not a broker, credential vault, provider adapter, or production OAuth validator.
No actual account, token, provider mutation, or arbitrary CLI execution.
"""
import argparse
import dataclasses
import hashlib
import json
import os
import pathlib
import platform
import shutil
import subprocess
import tempfile

PROVIDERS = {
    "github": ("gh", "workflow", "run"),
    "gitlab": ("glab", "ci", "run"),
    "colab": ("colab", "run"),
    "kaggle": ("kaggle", "kernels", "push"),
    "oci": ("oci", "compute", "instance", "launch"),
    "clasp": ("clasp", "push"),
}

@dataclasses.dataclass(frozen=True)
class VerifiedContext:
    # Synthetic stand-in for trusted verifier output, never caller supplied.
    issuer: str = "fixture-idp"
    audience: str = "fixture-belt"
    client: str = "client-a"
    subject: str = "persona-a"
    tenant: str = "tenant-a"
    expires: int = 200
    revoked: bool = False

@dataclasses.dataclass(frozen=True)
class BrokerContext:
    # Synthetic stand-in for an independently resolved opaque grant.
    provider: str
    subject: str = "persona-a"
    tenant: str = "tenant-a"
    resource: str = "fixture-resource"
    operations: tuple = ("observe", "execute_fixture")
    expires: int = 200
    revoked: bool = False

def evaluate(provider, context, request, broker, *, now=100):
    """Pure reference decision; no secret resolution and no execution."""
    if type(request) is not dict or set(request) != {
        "provider", "resource", "operation", "revision", "cost", "quota_known"
    }:
        return "INVALID_REQUEST"
    if context.issuer != "fixture-idp" or context.audience != "fixture-belt":
        return "DENIED_IDENTITY"
    if context.revoked or context.expires <= now:
        return "DENIED_SESSION"
    if context.client not in ("client-a", "client-b") or (
        context.subject, context.tenant
    ) != ("persona-a", "tenant-a"):
        return "DENIED_GRANT"
    if provider not in PROVIDERS or request["provider"] != provider:
        return "DENIED_PROVIDER"
    if request["resource"] != "fixture-resource":
        return "DENIED_RESOURCE"
    if request["operation"] not in ("observe", "execute_fixture"):
        return "DENIED_OPERATION"
    if context.client == "client-b" and request["operation"] != "observe":
        return "DENIED_GRANT"
    if request["revision"] != "fixture-revision-1":
        return "STALE_REVISION"
    if type(request["cost"]) is not int or request["cost"] != 0:
        return "DENIED_SPEND"
    if request["operation"] == "execute_fixture" and request["quota_known"] is not True:
        return "UNKNOWN_QUOTA"
    # Only independently resolved provider/subject/tenant/resource-bound grants.
    if broker.revoked or broker.expires <= now:
        return "DENIED_HANDLE"
    if (broker.provider, broker.subject, broker.tenant, broker.resource) != (
        provider, context.subject, context.tenant, request["resource"]
    ) or request["operation"] not in broker.operations:
        return "DENIED_HANDLE"
    return "ELIGIBLE_PLAN_ONLY"

def qualify(provider):
    c = VerifiedContext()
    base = dict(provider=provider, resource="fixture-resource",
                operation="execute_fixture", revision="fixture-revision-1",
                cost=0, quota_known=True)
    tests = []
    broker = BrokerContext(provider)
    def check(label, expected, context=c, credential=broker, **patch):
        actual = evaluate(provider, context, dict(base, **patch), credential)
        tests.append(dict(case=label, expected=expected, actual=actual,
                          passed=actual == expected))
    check("eligible", "ELIGIBLE_PLAN_ONLY")
    check("read", "ELIGIBLE_PLAN_ONLY", operation="observe", quota_known=False)
    check("issuer", "DENIED_IDENTITY", dataclasses.replace(c, issuer="other"))
    check("audience", "DENIED_IDENTITY", dataclasses.replace(c, audience="other"))
    check("other_client", "DENIED_GRANT", dataclasses.replace(c, client="client-c"))
    check("client_b_read", "ELIGIBLE_PLAN_ONLY",
          dataclasses.replace(c, client="client-b"), operation="observe")
    check("client_b_execute", "DENIED_GRANT", dataclasses.replace(c, client="client-b"))
    check("subject", "DENIED_GRANT", dataclasses.replace(c, subject="persona-b"))
    check("tenant", "DENIED_GRANT", dataclasses.replace(c, tenant="tenant-b"))
    check("revoked", "DENIED_SESSION", dataclasses.replace(c, revoked=True))
    check("expired", "DENIED_SESSION", dataclasses.replace(c, expires=100))
    check("provider", "DENIED_PROVIDER", provider="other")
    check("resource", "DENIED_RESOURCE", resource="other")
    check("operation", "DENIED_OPERATION", operation="raw_command")
    check("revision", "STALE_REVISION", revision="other")
    check("spend", "DENIED_SPEND", cost=1)
    check("bool_not_integer", "DENIED_SPEND", cost=False)
    check("quota", "UNKNOWN_QUOTA", quota_known=False)
    check("caller_credential", "INVALID_REQUEST", credential_ref="fixture-handle")
    check("other_provider_handle", "DENIED_HANDLE",
          credential=dataclasses.replace(broker, provider="other"))
    check("other_subject_handle", "DENIED_HANDLE",
          credential=dataclasses.replace(broker, subject="persona-b"))
    check("other_tenant_handle", "DENIED_HANDLE",
          credential=dataclasses.replace(broker, tenant="tenant-b"))
    check("other_resource_handle", "DENIED_HANDLE",
          credential=dataclasses.replace(broker, resource="other"))
    check("handle_scope", "DENIED_HANDLE",
          credential=dataclasses.replace(broker, operations=("observe",)))
    check("handle_revoked", "DENIED_HANDLE",
          credential=dataclasses.replace(broker, revoked=True))
    check("handle_expired", "DENIED_HANDLE",
          credential=dataclasses.replace(broker, expires=100))
    check("caller_identity", "INVALID_REQUEST", subject="persona-a")
    return tests

def cli_probe(provider, temp):
    command = PROVIDERS[provider]
    executable = shutil.which(command[0])
    if not executable:
        return {"status": "NOT_INSTALLED", "account_calls": 0}
    # Only local help; no arbitrary commands, credentials, or account operations.
    home = pathlib.Path(temp) / "empty-home"
    home.mkdir(exist_ok=True)
    env = {"HOME": str(home), "PATH": os.environ["PATH"], "CI": "1",
           "NO_COLOR": "1", "LANG": "C.UTF-8"}
    outcomes = []
    for argv in ([executable, "--help"], [executable, *command[1:], "--help"]):
        try:
            p = subprocess.run(argv, env=env, cwd=temp, capture_output=True,
                               timeout=25, stdin=subprocess.DEVNULL, check=False)
            outcomes.append({"arguments": argv[1:], "exit": p.returncode,
                             "stdout_bytes": len(p.stdout),
                             "stdout_sha256": hashlib.sha256(p.stdout).hexdigest(),
                             "stderr_bytes": len(p.stderr)})
        except subprocess.TimeoutExpired:
            outcomes.append({"arguments": argv[1:], "status": "TIMEOUT"})
    return {"status": "HELP_OBSERVED" if all(x.get("exit")==0 for x in outcomes)
            else "HELP_PARTIAL", "account_calls_requested": 0, "observations": outcomes}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--provider", choices=[*PROVIDERS, "all"], required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    providers = list(PROVIDERS) if args.provider == "all" else [args.provider]
    results = {}
    with tempfile.TemporaryDirectory() as temp:
        for provider in providers:
            results[provider] = {"tests": qualify(provider),
                                 "native_cli": cli_probe(provider, temp)}
    tests = [t for r in results.values() for t in r["tests"]]
    report = {"kind": "synthetic-authorization-oracle-and-local-help",
              "source_sha": os.environ.get("QUALIFICATION_SHA", "local"),
              "run_id": os.environ.get("GITHUB_RUN_ID", "local"),
              "architecture": platform.machine(), "results": results,
              "tests": len(tests), "passed": sum(t["passed"] for t in tests),
              "production_authentication": "NOT_TESTED",
              "native_mcp_and_account_operations": "NOT_TESTED"}
    pathlib.Path(args.output).write_text(json.dumps(report, indent=2)+"\n")
    print("Synthetic decisions:", report["passed"], "/", report["tests"])
    for provider, r in results.items():
        print(provider, r["native_cli"]["status"])
    return 0 if all(t["passed"] for t in tests) else 1

if __name__ == "__main__":
    raise SystemExit(main())
