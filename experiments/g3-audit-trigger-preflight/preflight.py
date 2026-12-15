#!/usr/bin/env python3
"""Isolated PostgreSQL SQL/fault-fixture preflight; never invokes MCPHub."""
import argparse
import json
import pathlib
import re
import subprocess
import sys
import time

CONTAINER = "toolbelt-g2-trigger-preflight-db"
NETWORK = "toolbelt-g2-trigger-preflight-net"
SQLSTATE = re.compile(r"ERROR:\\s*([0-9A-Z]{5}):")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", required=True)
    parser.add_argument("--arch", choices=("x64", "arm64"), required=True)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    checks = []
    receipt = {"schema": "toolbelt-g2-trigger-preflight/v1", "pass": False,
               "image": args.image, "expected_arch": args.arch,
               "checks": checks, "cleanup_scope": "one disposable local postgres container"}

    def check(name, passed):
        checks.append({"name": name, "pass": bool(passed)})
        if not passed:
            raise AssertionError(name)

    def docker(*argv, input_text=None, check=True, timeout=20):
        return subprocess.run(["docker", *argv], input=input_text, text=True,
                              capture_output=True, timeout=timeout, check=check)

    def psql(sql):
        return docker("exec", "-i", CONTAINER, "psql", "-X",
                      "-v", "ON_ERROR_STOP=1", "--set=VERBOSITY=verbose",
                      "-U", "postgres", "-d", "postgres",
                      input_text=sql, check=False)

    def count_rows():
        result = docker("exec", CONTAINER, "psql", "-X", "-A", "-t",
                        "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "postgres",
                        "-c", "SELECT count(*) FROM public.activities;",
                        check=True)
        return int(result.stdout.strip())

    try:
        docker("network", "create", NETWORK, timeout=15)
        started = time.monotonic()
        docker("run", "-d", "--name", CONTAINER, "--network", NETWORK,
               "-e", "POSTGRES_HOST_AUTH_METHOD=trust", args.image, timeout=40)
        ready = False
        for _ in range(40):
            probe = docker("exec", CONTAINER, "pg_isready", "-U", "postgres",
                           "-d", "postgres", check=False, timeout=4)
            if probe.returncode == 0:
                ready = True
                break
            time.sleep(.25)
        check("postgres_ready", ready)
        info = docker("image", "inspect", "--format",
                      "{{.Id}}|{{.Os}}|{{.Architecture}}", args.image, check=True)
        image_id, os_name, arch = info.stdout.strip().split("|")
        expected = "amd64" if args.arch == "x64" else "arm64"
        check("native_postgres_architecture",
              os_name == "linux" and arch == expected)
        receipt.update({"image_id": image_id, "postgres_arch": f"{os_name}/{arch}",
                       "startup_ms": round((time.monotonic()-started)*1000, 2)})

        schema = psql("CREATE TABLE public.activities "
                      "(id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, "
                      "marker text NOT NULL);")
        check("synthetic_table_created", schema.returncode == 0)

        malformed = (
            "CREATE OR REPLACE FUNCTION public.tb_g2_reject_activity() "
            "RETURNS trigger LANGUAGE plpgsql AS $ BEGIN "
            "RAISE EXCEPTION 'SYNTHETIC_G2_ACTIVITY_INSERT_BLOCK'; "
            "END; $;")
        bad = psql(malformed)
        match = SQLSTATE.search(bad.stdout + bad.stderr)
        malformed_state = match.group(1) if match else None
        check("original_single_dollar_function_rejected",
              bad.returncode != 0 and malformed_state == "42601")
        absent = docker("exec", CONTAINER, "psql", "-X", "-A", "-t",
                        "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "postgres",
                        "-c", "SELECT count(*) FROM pg_proc WHERE proname='tb_g2_reject_activity';",
                        check=True)
        check("malformed_function_not_created", absent.stdout.strip() == "0")
        receipt["malformed"] = {"rejected": bad.returncode != 0,
                                "sqlstate": malformed_state,
                                "classification": "invalid_sql_syntax"}

        dollar = chr(36) * 2
        function_sql = (
            "CREATE OR REPLACE FUNCTION public.tb_g2_reject_activity() "
            "RETURNS trigger LANGUAGE plpgsql AS " + dollar +
            " BEGIN RAISE EXCEPTION 'SYNTHETIC_G2_ACTIVITY_INSERT_BLOCK' "
            "USING ERRCODE = 'P0001'; END; " + dollar + ";")
        function = psql(function_sql)
        check("valid_function_created_separately", function.returncode == 0)
        receipt["function_create"] = {"success": function.returncode == 0}

        table = psql("INSERT INTO public.activities(marker) VALUES ('baseline');")
        check("baseline_insert_succeeded", table.returncode == 0)
        before_fault = count_rows()

        trigger = psql("CREATE TRIGGER tb_g2_activity_denied BEFORE INSERT "
                       "ON public.activities FOR EACH ROW "
                       "EXECUTE FUNCTION public.tb_g2_reject_activity();")
        check("trigger_created_separately", trigger.returncode == 0)
        present = docker("exec", CONTAINER, "psql", "-X", "-A", "-t",
                         "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "postgres",
                         "-c", "SELECT count(*) FROM pg_trigger "
                               "WHERE tgname='tb_g2_activity_denied' AND NOT tgisinternal;",
                         check=True)
        check("trigger_catalog_readback", present.stdout.strip() == "1")

        canary = psql("INSERT INTO public.activities(marker) VALUES ('fault-canary');")
        match = SQLSTATE.search(canary.stdout + canary.stderr)
        canary_state = match.group(1) if match else None
        check("trigger_rejected_canary_with_expected_sqlstate",
              canary.returncode != 0 and canary_state == "P0001")
        after_fault = count_rows()
        check("rejected_insert_left_no_row", after_fault == before_fault)

        drop_trigger = psql("DROP TRIGGER tb_g2_activity_denied "
                            "ON public.activities;")
        check("trigger_dropped_separately", drop_trigger.returncode == 0)
        drop_function = psql("DROP FUNCTION public.tb_g2_reject_activity();")
        check("function_dropped_separately", drop_function.returncode == 0)
        recovery = psql("INSERT INTO public.activities(marker) VALUES ('recovered');")
        after_recovery = count_rows()
        check("post_drop_recovery_insert_succeeded",
              recovery.returncode == 0 and after_recovery == before_fault + 1)
        receipt.update({"trigger_create": {"success": trigger.returncode == 0,
                                           "catalog_rows": int(present.stdout.strip())},
                        "canary": {"rejected": canary.returncode != 0,
                                   "sqlstate": canary_state,
                                   "classification": "synthetic_trigger_rejection"},
                        "rows": {"before_fault": before_fault,
                                 "after_fault": after_fault,
                                 "after_recovery": after_recovery},
                        "recovery_insert": {"success": recovery.returncode == 0}})
        receipt["pass"] = True
    except Exception as exc:
        receipt["failure_class"] = type(exc).__name__
        if isinstance(exc, AssertionError) and exc.args:
            receipt["failed_check"] = str(exc.args[0])[:120]
        # Never retain raw SQL, stdout, stderr, credentials, or process environment.
    finally:
        receipt["checks"] = checks
        (args.out/"receipt.json").write_text(json.dumps(receipt, sort_keys=True,
                                                        indent=2)+"\n")
        print("PG_TRIGGER_PREFLIGHT", json.dumps({
            "pass": receipt["pass"], "arch": args.arch,
            "checks": len(checks), "failure_class": receipt.get("failure_class"),
            "failed_check": receipt.get("failed_check")}, sort_keys=True), flush=True)
    return 0 if receipt["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
